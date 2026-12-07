#!/usr/bin/env python3
"""CDK app for the continuous-monitoring stack.

  MONITORING_STAGE=image  -> only ECR + CodeBuild (deploy.sh step 1)
  otherwise               -> the monitoring stack (needs SCANNER_IMAGE by digest)
"""
import json
import os
from pathlib import Path

import aws_cdk as cdk

from monitoring.config import IMAGE_STACK_NAME, STACK_NAME, MonitoringConfig
from monitoring.image_stack import MonitoringImageStack
from monitoring.stack import MonitoringStack

# Feature flags from cdk.json also apply when app.py runs without the CDK CLI (tests, CI).
CONTEXT = json.loads((Path(__file__).resolve().parent / 'cdk.json').read_text())['context']
app = cdk.App(outdir=os.getenv('CDK_OUTDIR'), context=CONTEXT)
env = cdk.Environment(account=os.getenv('CDK_DEFAULT_ACCOUNT'), region=os.getenv('CDK_DEFAULT_REGION'))
if os.getenv('MONITORING_STAGE') == 'image':
    stack = MonitoringImageStack(app, IMAGE_STACK_NAME, env=env)
else:
    stack = MonitoringStack(app, os.getenv('STACK_NAME', STACK_NAME), config=MonitoringConfig.from_env(), env=env)
# aws-cn rejects Tags on Lambda event source mappings ("Tags not supported in request").
cdk.Tags.of(stack).add('Application', 'ServiceScreenerMonitoring',
                       exclude_resource_types=['AWS::Lambda::EventSourceMapping'])
app.synth()
