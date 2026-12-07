#!/usr/bin/env python3
"""CDK app for the continuous-monitoring stack.

  MONITORING_STAGE=image  -> only ECR + CodeBuild (deploy.sh step 1)
  MONITORING_STAGE=audit  -> CloudTrail trail for plan/exception writes (AUDIT_TABLE_ARNS)
  MONITORING_STAGE=portal -> internal portal (phase 3); phase 1 names come from environment variables
  otherwise               -> the monitoring stack (needs SCANNER_IMAGE by digest)
"""
import json
import os
from pathlib import Path

import aws_cdk as cdk

from monitoring.audit_stack import MonitoringAuditStack
from monitoring.config import AUDIT_STACK_NAME, IMAGE_STACK_NAME, STACK_NAME, MonitoringConfig
from monitoring.image_stack import MonitoringImageStack
from monitoring.portal_stack import PORTAL_STACK_NAME, MonitoringPortalStack, PortalConfig
from monitoring.stack import MonitoringStack

# Feature flags from cdk.json also apply when app.py runs without the CDK CLI (tests, CI).
CONTEXT = json.loads((Path(__file__).resolve().parent / 'cdk.json').read_text())['context']
app = cdk.App(outdir=os.getenv('CDK_OUTDIR'), context=CONTEXT)
env = cdk.Environment(account=os.getenv('CDK_DEFAULT_ACCOUNT'), region=os.getenv('CDK_DEFAULT_REGION'))
stage = os.getenv('MONITORING_STAGE')
if stage == 'image':
    stack = MonitoringImageStack(app, IMAGE_STACK_NAME, env=env)
elif stage == 'audit':
    arns = [arn.strip() for arn in os.getenv('AUDIT_TABLE_ARNS', '').split(',') if arn.strip()]
    stack = MonitoringAuditStack(app, AUDIT_STACK_NAME, table_arns=arns, env=env)
elif stage == 'portal':
    stack = MonitoringPortalStack(app, os.getenv('STACK_NAME', PORTAL_STACK_NAME), config=PortalConfig.from_env(), env=env)
else:
    stack = MonitoringStack(app, os.getenv('STACK_NAME', STACK_NAME), config=MonitoringConfig.from_env(), env=env)
# aws-cn rejects Tags on Lambda event source mappings ("Tags not supported in request").
cdk.Tags.of(stack).add('Application', 'ServiceScreenerMonitoring',
                       exclude_resource_types=['AWS::Lambda::EventSourceMapping'])
app.synth()
