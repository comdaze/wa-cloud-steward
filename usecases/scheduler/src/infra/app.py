#!/usr/bin/env python3
import os

import aws_cdk as cdk


from service_screener_automation.service_screener_automation_stack import ServiceScreenerAutomationStack


app = cdk.App(outdir=os.getenv('CDK_OUTDIR'))
stack = ServiceScreenerAutomationStack(app, "ServiceScreenerAutomationStack",
    env=cdk.Environment(
        account=os.getenv('CDK_DEFAULT_ACCOUNT'),
        region=os.getenv('CDK_DEFAULT_REGION'),
    ),
    )
cdk.Tags.of(stack).add("Application", "Screener")
app.synth()
