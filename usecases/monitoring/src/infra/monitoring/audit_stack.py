"""CloudTrail trail for plan and exception table writes (design 8).

A separate stack from the monitoring stack. Some accounts reject DynamoDB data
event selectors ("The AWS::DynamoDB::Table data resource type is not
supported"); when that happens only this stack fails, and deploy.sh reports
that config writes are not audited instead of rolling back the whole deployment.
"""

import re

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_cloudtrail as cloudtrail
from aws_cdk import aws_s3 as s3
from constructs import Construct

TABLE_ARN_PATTERN = re.compile(r'^arn:aws(-cn|-us-gov)?:dynamodb:[a-z0-9-]+:\d{12}:table/[A-Za-z0-9_.-]{3,255}$')


class MonitoringAuditStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, table_arns, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if not table_arns or any(TABLE_ARN_PATTERN.fullmatch(arn) is None for arn in table_arns):
            raise ValueError('AUDIT_TABLE_ARNS must list the plan and exception table ARNs')
        bucket = s3.Bucket(
            self, 'ConfigAuditLogs', block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True, versioned=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED, removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(365))])
        trail = cloudtrail.Trail(self, 'ConfigAuditTrail', bucket=bucket, is_multi_region_trail=False,
                                 include_global_service_events=False, enable_file_validation=True)
        cfn_trail = trail.node.default_child
        cfn_trail.add_property_deletion_override('EventSelectors')
        cfn_trail.add_property_override('AdvancedEventSelectors', [{
            'Name': 'Plan and exception writes',
            'FieldSelectors': [
                {'Field': 'eventCategory', 'Equals': ['Data']},
                {'Field': 'resources.type', 'Equals': ['AWS::DynamoDB::Table']},
                {'Field': 'resources.ARN', 'Equals': sorted(table_arns)},
                {'Field': 'readOnly', 'Equals': ['false']},
            ]}])
        CfnOutput(self, 'ConfigAuditTrailBucket', value=bucket.bucket_name)
