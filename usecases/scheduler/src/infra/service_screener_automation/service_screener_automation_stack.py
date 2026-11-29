from aws_cdk import (
    Duration,
    Stack,
    Size,
    RemovalPolicy,
    aws_ec2 as ec2,
    aws_batch as batch,
    aws_ecs as ecs,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_cloudtrail as cloudtrail,
    aws_cloudwatch as cloudwatch,
    aws_kms as kms,
    aws_s3 as s3,
    aws_dynamodb as dynamodb,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_sqs as sqs,
    aws_lambda_event_sources as eventsources,
    aws_scheduler as scheduler,
    CfnOutput
)
from os import path, environ
import re
from constructs import Construct

# Data-plane reads in ReadOnlyAccess that the scanner never makes (it reads configuration).
SCANNER_DENIED_DATA_READS = [
    "s3:GetObject", "s3:GetObjectVersion",
    "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan",
    "dynamodb:GetRecords", "dynamodb:PartiQLSelect",
    "sqs:ReceiveMessage",
    "kinesis:GetRecords",
    "glacier:GetJobOutput",
]
# Item writes on the config table, which only CONFIG_WRITER_ARNS may make. These also
# authorize TransactWriteItems and ExecuteTransaction/ExecuteStatement, which have no IAM
# actions of their own. ImportTable and restores create new tables, and UpdateTable/
# DeleteTable write no items (denying them would lock out the stack's own deployments).
CONFIG_WRITE_ACTIONS = [
    "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem",
    "dynamodb:PartiQLInsert", "dynamodb:PartiQLUpdate", "dynamodb:PartiQLDelete",
]


class ServiceScreenerAutomationStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        dirname = path.dirname(__file__)
        super().__init__(scope, construct_id, **kwargs)
        bucket_name = environ["BUCKET_NAME"]
        # The scanner image runs with the job role, so it must be one the operator built
        # and controls (an ECR image, ideally pinned by digest), not a public default.
        container_image = environ.get("SCREENER_IMAGE", "").strip()
        if not container_image:
            raise ValueError("SCREENER_IMAGE is required: build usecases/scheduler/docker into your own ECR repository")
        # Upper bound on concurrent scan capacity (each scan job uses 2 vCPU).
        max_vcpus = int(environ.get("MAX_VCPUS", "16"))
        # Member-account role names the scanner may assume (crossAccounts.json RoleName values).
        # Defaults: the crossAccountRoleCF.yml role name and CrossAccountsValidator's fallback.
        cross_account_role_names = [
            name.strip() for name in environ.get(
                "CROSS_ACCOUNT_ROLE_NAMES", "ServiceScreenerAssumeRole,ServiceScreenerAutomationRole"
            ).split(",")
            if name.strip()
        ]
        # E-mail domains that may receive findings, e.g. "example.com". Required: an empty
        # allowlist would let any config writer mail the findings anywhere.
        allowed_email_domains = ",".join(
            d.strip().lower() for d in environ.get("ALLOWED_EMAIL_DOMAINS", "").split(",") if d.strip())
        if not allowed_email_domains:
            raise ValueError("ALLOWED_EMAIL_DOMAINS is required, e.g. ALLOWED_EMAIL_DOMAINS=example.com")
        # IAM roles/users (ARN, trailing * allowed) that may add, change or delete scan
        # configs; the table's resource policy denies item writes to everyone else.
        config_writer_arns = [a.strip() for a in environ.get("CONFIG_WRITER_ARNS", "").split(",") if a.strip()]
        if not config_writer_arns or any(
                re.fullmatch(r"arn:aws(-cn|-us-gov)?:iam::\d{12}:(role|user)/[A-Za-z0-9+=,.@_/-]*[A-Za-z0-9+=,.@_-]\*?", a) is None
                for a in config_writer_arns):
            raise ValueError("CONFIG_WRITER_ARNS is required: comma-separated IAM role/user ARNs that manage schedules")
        # A CloudTrail trail records who wrote each config item (data events on the table).
        # Set CONFIG_AUDIT_TRAIL=false only if another trail already logs them.
        config_audit_trail = environ.get("CONFIG_AUDIT_TRAIL", "true").strip().lower() not in ("0", "false", "no")
        # Only needed to scan opt-in Regions of the aws partition across accounts while the
        # account still issues v1 STS tokens; setting the account to v2 once avoids it.
        manage_sts_token_version = environ.get("MANAGE_STS_TOKEN_VERSION", "").strip().lower() in ("1", "true", "yes")
        # crossAccounts ExternalIdSecret values must name secrets under this prefix.
        external_id_secret_prefix = environ.get("EXTERNAL_ID_SECRET_PREFIX", "service-screener/").strip()
        # Set TABLE_CMK=true for a customer managed KMS key on the config table.
        table_cmk = environ.get("TABLE_CMK", "").strip().lower() in ("1", "true", "yes")
        prefix="Screener"

        vpc = ec2.Vpc(self, "VPC",
                    max_azs=2,
                    nat_gateways=0,
                    subnet_configuration=[
                        ec2.SubnetConfiguration(
                            name="Public",
                            subnet_type=ec2.SubnetType.PUBLIC,
                            cidr_mask=24
                        )
                        # ),
                        # ec2.SubnetConfiguration(
                        #     name="Isolated",
                        #     subnet_type=ec2.SubnetType.PRIVATE_ISOLATED,
                        #     cidr_mask=24
                        # )
                    ]
        
        )
        #add check for existing bucket
        #S3 Bucket
        # Access log for the findings bucket: who read which config's findings.
        access_log_bucket = s3.Bucket(self, "FindingsAccessLogs",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            # ACLs off: log delivery is granted through the bucket policy.
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(365))]
        )
        bucket = s3.Bucket(self, bucket_name,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            versioned=True,
            removal_policy=RemovalPolicy.RETAIN,
            event_bridge_enabled=True,
            server_access_logs_bucket=access_log_bucket,
            server_access_logs_prefix="findings/"
        )
        #Create Batch
        # Scanner tasks need outbound HTTPS to AWS APIs and nothing else; no inbound rules.
        # (Traffic to the VPC DNS resolver is not filtered by security groups.)
        scanner_sg = ec2.SecurityGroup(self, "ScreenerTaskSG",
            vpc=vpc,
            description="Service Screener scan tasks: outbound HTTPS only",
            allow_all_outbound=False,
            allow_all_ipv6_outbound=False
        )
        scanner_sg.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "AWS API endpoints over HTTPS")
        batch_compute_env = batch.FargateComputeEnvironment(self, "ScreenerEnv",
            vpc=vpc,
            spot=True,
            maxv_cpus=max_vcpus,
            security_groups=[scanner_sg]
        )
        # Tags.of(batch_compute_env).add("Application", "Screener")
        job_queue = batch.JobQueue(self, "ScreenerQueue",
            priority=1,
            compute_environments=[batch.OrderedComputeEnvironment(
                compute_environment=batch_compute_env,
                order=1
            )
            ]
        )
        job_role_ = iam.Role(self, "ScreenerJobRole",
            assumed_by=iam.ServicePrincipal("ecs-tasks.amazonaws.com"),
            description="Screener ECS JOB Scheduler Role"
        )
        # The scan only uploads its results; it never reads or deletes other configs' objects.
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=[bucket.bucket_arn+"/*"],
            actions=["s3:PutObject"]
        ))
        # Cross-account scans may only assume these member-account roles.
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=[
                "arn:{}:iam::*:role/{}".format(self.partition, role_name)
                for role_name in cross_account_role_names
            ],
            actions=["sts:AssumeRole"]
        ))
        # crossAccounts may reference ExternalIds stored in Secrets Manager under the prefix.
        if external_id_secret_prefix:
            job_role_.add_to_policy(iam.PolicyStatement(
                resources=["arn:{}:secretsmanager:{}:{}:secret:{}*".format(
                    self.partition, self.region, self.account, external_id_secret_prefix)],
                actions=["secretsmanager:GetSecretValue"]
            ))
        # The scanner can switch the account's STS global endpoint token version before
        # cross-account validation (account-wide write, no resource-level permissions).
        if manage_sts_token_version:
            job_role_.add_to_policy(iam.PolicyStatement(
                resources=["*"],
                actions=["iam:SetSecurityTokenServicePreferences"]
            ))
        job_role_.add_managed_policy(iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"))
        # Read-only calls the scanner makes that ReadOnlyAccess omits (see
        # skills/aws-service-screener/references/iam-permissions.md). The scanner lists
        # Glue connections with HidePassword=true; IAM cannot enforce that.
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=[self.format_arn(service="glue", region="*", resource="catalog"),
                       self.format_arn(service="glue", region="*", resource="connection", resource_name="*")],
            actions=["glue:GetConnections"]
        ))
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=["*"],
            actions=["cur:DescribeReportDefinitions"]
        ))
        # ReadOnlyAccess also reads data; the scanner reads only configuration.
        job_role_.add_to_policy(iam.PolicyStatement(
            effect=iam.Effect.DENY,
            resources=["*"],
            actions=SCANNER_DENIED_DATA_READS
        ))
        # Only the scanner's empty ssv2-* marker stacks in this account.
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=[self.format_arn(service="cloudformation", region="*", resource="stack", resource_name="ssv2-*/*")],
            actions=["cloudformation:CreateStack","cloudformation:DeleteStack"]
        ))
        #Job Definition
        job_defn = batch.EcsJobDefinition(self, "JobDefn",
            container=batch.EcsFargateContainerDefinition(self, "ScreenerContainer",
                image=ecs.ContainerImage.from_registry(container_image),
                memory= Size.mebibytes(4096),
                cpu=2,
                ephemeral_storage_size=Size.gibibytes(30),
                fargate_cpu_architecture=ecs.CpuArchitecture.X86_64,
                fargate_operating_system_family=ecs.OperatingSystemFamily.LINUX,
                job_role=job_role_,
                assign_public_ip=True,
                logging=ecs.LogDriver.aws_logs(
                    stream_prefix="screener",
                    log_group=logs.LogGroup(self, "ScreenerJobLogs", retention=logs.RetentionDays.ONE_YEAR),
                ),
            ),
        )
        # The execution role pulls the image and writes logs; it needs no bucket access.

        eb_role = iam.Role(self, "ScreenerEbRole",
            assumed_by=iam.ServicePrincipal("scheduler.amazonaws.com"),
            description="Screener Eventbridge Scheduler Role"
        )
        eb_role.add_to_policy(iam.PolicyStatement(
            resources=[job_defn.container.execution_role.role_arn],
            actions=["iam:PassRole"],
            conditions={"StringEquals": {"iam:PassedToService": "batch.amazonaws.com"}}
        ))
        # Only this stack's queue and job definition (any revision).
        eb_role.add_to_policy(iam.PolicyStatement(
            resources=[
                job_queue.job_queue_arn,
                self.format_arn(service="batch", resource="job-definition",
                                resource_name=job_defn.job_definition_name + ":*"),
            ],
            actions=["batch:SubmitJob"]
        ))
        #EventBridge Definitions
        cfn_schedule_group = scheduler.CfnScheduleGroup(self, "ScreenerScheduleGroup",
            name="ScreenerScheduleGroup"
        )

        #DynamoDB Table
        table = dynamodb.TableV2(self, "screener-scheduler",
            partition_key=dynamodb.Attribute(
                name="name",
                type=dynamodb.AttributeType.STRING
            ),
            dynamo_stream=dynamodb.StreamViewType.NEW_IMAGE,
            point_in_time_recovery=True,
            # A config decides which accounts are scanned and who gets the findings.
            # ("*" is this table: a resource policy cannot reference its own ARN.)
            resource_policy=iam.PolicyDocument(statements=[iam.PolicyStatement(
                sid="OnlyConfigWritersChangeSchedules",
                effect=iam.Effect.DENY,
                principals=[iam.AnyPrincipal()],
                actions=CONFIG_WRITE_ACTIONS,
                resources=["*"],
                conditions={"ArnNotLike": {"aws:PrincipalArn": config_writer_arns}},
            )]),
            # Key use is recorded in CloudTrail; a customer managed key is optional.
            encryption=(dynamodb.TableEncryptionV2.customer_managed_key(
                kms.Key(self, "ScreenerTableKey", enable_key_rotation=True,
                        description="Service Screener scheduler config table",
                        removal_policy=RemovalPolicy.RETAIN))
                if table_cmk else dynamodb.TableEncryptionV2.aws_managed_key())
        )
        #Lambda Update Function
        update_fn = lambda_.Function(self, "ScreenerUpdate",
            runtime=lambda_.Runtime.PYTHON_3_12,
            retry_attempts=1,
            handler="configUpdater.lambda_handler",
            code=lambda_.Code.from_asset(path.join(dirname, "../../lambda/ssv2_configUpdater")),
            timeout=Duration.minutes(5),
            log_group=logs.LogGroup(self, "ScreenerUpdateLogs", retention=logs.RetentionDays.ONE_YEAR),
            # dead_letter_topic=
            environment={
                "SSV2_S3_BUCKET": bucket.bucket_name,
                "SSV2_SNSARN_PREFIX": prefix,
                "SSV2_REGION": self.region,
                "SSV2_PARTITION": self.partition,
                "SSV2_EVENTBRIDGE_ROLES_ARN": eb_role.role_arn,
                "SSV2_JOB_QUEUE": job_queue.job_queue_name,
                "SSV2_JOB_DEF": job_defn.job_definition_name,
                "SSV2_SCHEDULER_NAME": cfn_schedule_group.name,
                "SSV2_CROSS_ACCOUNT_ROLE_NAMES": ",".join(cross_account_role_names),
                "SSV2_EXTERNAL_ID_SECRET_PREFIX": external_id_secret_prefix,
                "SSV2_ALLOWED_EMAIL_DOMAINS": allowed_email_domains
            }
        )
        # A record that keeps failing is parked here instead of blocking the stream.
        config_dlq = sqs.Queue(self, "ScreenerUpdateDLQ",
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            enforce_ssl=True,
            retention_period=Duration.days(14)
        )
        update_fn.add_event_source(eventsources.DynamoEventSource(table,
            starting_position=lambda_.StartingPosition.LATEST,
            batch_size=1,
            retry_attempts=3,
            bisect_batch_on_error=True,
            on_failure=eventsources.SqsDlq(config_dlq),
            # filters=[lambda_.FilterCriteria.filter({"event_name": lambda_.FilterRule.or_("INSERT", "UPDATE")})],
        ))
        #Update function's role
        update_role = update_fn.role
        table.grant_read_data(update_role)
        # Only the ScreenerScheduler-* schedules in this stack's group.
        update_role.add_to_policy(iam.PolicyStatement(
            resources=[self.format_arn(service="scheduler", resource="schedule",
                                       resource_name=cfn_schedule_group.name + "/ScreenerScheduler-*")],
            actions=["scheduler:CreateSchedule", "scheduler:UpdateSchedule", "scheduler:DeleteSchedule"]
        ))
        # Only the Screener-* topics; subscriptions are e-mail only.
        topic_arn_pattern = self.format_arn(service="sns", resource=prefix + "-*")
        update_role.add_to_policy(iam.PolicyStatement(
            resources=[topic_arn_pattern],
            actions=["sns:CreateTopic", "sns:DeleteTopic", "sns:ListSubscriptionsByTopic", "sns:Unsubscribe",
                     "sns:SetTopicAttributes"]
        ))
        update_role.add_to_policy(iam.PolicyStatement(
            resources=[topic_arn_pattern],
            actions=["sns:Subscribe"],
            conditions={"StringEquals": {"sns:Protocol": "email"}}
        ))
        update_role.add_to_policy(iam.PolicyStatement(
            resources=["*"],
            actions=["sns:ListTopics"]
        ))
        update_role.add_to_policy(iam.PolicyStatement(
            resources=[eb_role.role_arn],
            actions=["iam:PassRole"]
        ))
        #Findings Function
        # results_fn = PythonFunction(self, "ScreenerResultsProcessor",
        #     entry=path.join(dirname, "../../lambda/ssv2_resultProcesser"),  # required
        #     runtime=lambda_.Runtime.PYTHON_3_12,  # required
        #     index="resultProcesser.py",  # optional, defaults to 'index.py'
        #     handler="lambda_handler",
        #     retry_attempts=1,
        #     timeout=Duration.minutes(5),
        #     environment={
                
        #     }
        # )
        # A digest that still fails after the retry is parked here instead of being lost.
        results_dlq = sqs.Queue(self, "ScreenerResultsDLQ",
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            enforce_ssl=True,
            retention_period=Duration.days(14)
        )
        results_fn = lambda_.Function(self, "ScreenerResultsProcessor",
            runtime=lambda_.Runtime.PYTHON_3_12,
            retry_attempts=1,
            handler="resultProcesser.lambda_handler",
            code=lambda_.Code.from_asset(path.join(dirname, "../../lambda/ssv2_resultProcesser")),
            timeout=Duration.minutes(5),
            log_group=logs.LogGroup(self, "ScreenerResultsLogs", retention=logs.RetentionDays.ONE_YEAR),
            dead_letter_queue=results_dlq,
            environment={
                "SSV2_SNSARN_PREFIX": prefix
            }
        )
        cloudwatch.Alarm(self, "ScreenerResultsErrors",
            metric=results_fn.metric_errors(period=Duration.hours(1)),
            threshold=1,
            evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
            alarm_description="The findings e-mail failed; see ScreenerResultsDLQ and the function logs"
        )
        # Topic policies set by the config Lambda let only this role publish.
        update_fn.add_environment("SSV2_PUBLISHER_ROLE_ARN", results_fn.role.role_arn)
        event_rule = events.Rule(self, 'ScreenerResultRule',
            event_pattern=events.EventPattern(
                source=["aws.s3"],
                detail_type=["Object Created"],
                detail={
                    "bucket": {
                        "name": [bucket.bucket_name]
                    },
                    "object": {
                        "key": [{
                            "wildcard": "*.zip"
                        }]
                    }
                }
            )
        )
        event_rule.add_target(targets.LambdaFunction(results_fn))

        results_fn.role.add_to_policy(iam.PolicyStatement(
            resources=[self.format_arn(service="sns", resource=prefix+"*")],
            actions=["sns:Publish"]
        ))
        # ListTopics has no resource-level permissions, so it needs Resource "*".
        results_fn.role.add_to_policy(iam.PolicyStatement(
            resources=["*"],
            actions=["sns:ListTopics"]
        ))

        # The result processor only reads workbooks.
        results_fn.role.add_to_policy(iam.PolicyStatement(
            resources=[bucket.bucket_arn+"/*"],
            actions=["s3:GetObject"]
        ))
        results_fn.role.add_to_policy(iam.PolicyStatement(
            resources=[bucket.bucket_arn],
            actions=["s3:ListBucket"]
        ))

        if config_audit_trail:
            audit_bucket = s3.Bucket(self, "ConfigAuditLogs",
                block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                encryption=s3.BucketEncryption.S3_MANAGED,
                enforce_ssl=True,
                versioned=True,
                object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
                removal_policy=RemovalPolicy.RETAIN,
                lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(365))]
            )
            trail = cloudtrail.Trail(self, "ConfigAuditTrail",
                bucket=audit_bucket,
                is_multi_region_trail=False,
                include_global_service_events=False,
                enable_file_validation=True
            )
            # Advanced selectors replace the default management events: only write data
            # events of the config table, i.e. who added, changed or deleted a config.
            cfn_trail = trail.node.default_child
            cfn_trail.add_property_deletion_override("EventSelectors")
            cfn_trail.add_property_override("AdvancedEventSelectors", [{
                "Name": "Config table writes",
                "FieldSelectors": [
                    {"Field": "eventCategory", "Equals": ["Data"]},
                    {"Field": "resources.type", "Equals": ["AWS::DynamoDB::Table"]},
                    {"Field": "resources.ARN", "Equals": [table.table_arn]},
                    {"Field": "readOnly", "Equals": ["false"]},
                ],
            }])
            CfnOutput(self, "ConfigAuditTrailBucket",
                value=audit_bucket.bucket_name,
                description="CloudTrail data events for config table writes"
            )
        # In your __init__ method, after creating the DynamoDB table:
        CfnOutput(self, "DynamoDBTableName", 
            value=table.table_name,
            description="The name of the DynamoDB table"
        )
        CfnOutput(self, "ConfigUpdateDeadLetterQueue",
            value=config_dlq.queue_url,
            description="Config changes that could not be applied after retries"
        )
        
        ## Comment out, use AWS CLI to generate the first insert instead
        '''
        initial_insert = custom_resources.AwsCustomResource(
            scope=self,
            id='InitialConfigInsert',
            policy=custom_resources.AwsCustomResourcePolicy.from_sdk_calls(resources=[table.table_arn]),
            on_create=self.insert(table),
            resource_type='Custom::MyCustomResource'
        )
        initial_insert.node.add_dependency(cfn_schedule_group)
        initial_insert.node.add_dependency(update_fn)


    def insert(self, table):
            insert_params = {

                "TableName": table.table_name,
                "Item": {
                    "name": {"S": environ["NAME"]},
                    "emails": {"SS": environ["EMAIL_LIST"].split(",")},
                    "services": {"SS": environ["SERVICES"].split(",")},
                    "regions": {"SS": environ["REGIONS"].split(",")},
                    "frequency": {"S": environ["FREQUENCY"]},
                    "crossAccounts": {"S": environ["CROSSACCOUNTS"]}
                }

            }
            return custom_resources.AwsSdkCall(
                action='putItem',
                service='dynamodb',
                parameters=insert_params,
                physical_resource_id=custom_resources.PhysicalResourceId.of(table.table_name+'_insert')
            )
            '''


