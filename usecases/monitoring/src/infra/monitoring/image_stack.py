"""ECR repository and CodeBuild project that build the scan image from one commit (design 8, 10)."""

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_codebuild as codebuild
from aws_cdk import aws_ecr as ecr
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from constructs import Construct

REPOSITORY_NAME = 'service-screener-monitor'

BUILDSPEC = {
    'version': '0.2',
    'phases': {
        'pre_build': {'commands': [
            'REGISTRY="${REPOSITORY_URI%%/*}"',
            'aws ecr get-login-password --region "$AWS_REGION" | docker login --username AWS --password-stdin '
            '"$REGISTRY"',
        ]},
        'build': {'commands': [
            'test -n "$SCANNER_GIT_REF"',
            'docker build -f usecases/monitoring/image/Dockerfile --build-arg SCANNER_GIT_REF="$SCANNER_GIT_REF" '
            '--build-arg BASE_IMAGE="$BASE_IMAGE" --build-arg PIP_INDEX_URL="$PIP_INDEX_URL" '
            '-t "$REPOSITORY_URI:$SCANNER_GIT_REF" .',
        ]},
        'post_build': {'commands': [
            'test "$CODEBUILD_BUILD_SUCCEEDING" = "1"',
            'docker push "$REPOSITORY_URI:$SCANNER_GIT_REF"',
        ]},
    },
}


class MonitoringImageStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        repository = ecr.Repository(
            self, 'ScanImage', repository_name=REPOSITORY_NAME,
            image_tag_mutability=ecr.TagMutability.IMMUTABLE, image_scan_on_push=True,
            encryption=ecr.RepositoryEncryption.AES_256, removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[ecr.LifecycleRule(max_image_count=30, description='keep the last 30 builds')])
        source = s3.Bucket(
            self, 'BuildSource', block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True, versioned=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED, removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(90),
                                              noncurrent_version_expiration=Duration.days(7))])
        project = codebuild.Project(
            self, 'ScanImageBuild',
            source=codebuild.Source.s3(bucket=source, path='source/scanner.zip'),
            environment=codebuild.BuildEnvironment(
                build_image=codebuild.LinuxBuildImage.STANDARD_7_0, privileged=True,
                compute_type=codebuild.ComputeType.MEDIUM),
            environment_variables={
                'REPOSITORY_URI': codebuild.BuildEnvironmentVariable(value=repository.repository_uri),
                'SCANNER_GIT_REF': codebuild.BuildEnvironmentVariable(value=''),
                'BASE_IMAGE': codebuild.BuildEnvironmentVariable(
                    value='public.ecr.aws/docker/library/python:3.12-slim'),
                'PIP_INDEX_URL': codebuild.BuildEnvironmentVariable(value='https://pypi.org/simple'),
            },
            build_spec=codebuild.BuildSpec.from_object(BUILDSPEC),
            timeout=Duration.minutes(60),
            logging=codebuild.LoggingOptions(cloud_watch=codebuild.CloudWatchLoggingOptions(
                log_group=logs.LogGroup(self, 'BuildLogs', retention=logs.RetentionDays.ONE_YEAR,
                                        removal_policy=RemovalPolicy.RETAIN))))
        repository.grant_pull_push(project)
        project.add_to_role_policy(iam.PolicyStatement(actions=['ecr:GetAuthorizationToken'], resources=['*']))
        self.repository = repository
        CfnOutput(self, 'RepositoryUri', value=repository.repository_uri)
        CfnOutput(self, 'RepositoryName', value=repository.repository_name)
        CfnOutput(self, 'BuildProject', value=project.project_name)
        CfnOutput(self, 'BuildSourceBucket', value=source.bucket_name)
