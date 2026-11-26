import re
import uuid
import sys

import boto3
import botocore
from botocore.config import Config as bConfig

from utils.Config import Config
from utils.Tools import _warn, _info

# Every scan creates an empty marker stack named ssv2-<12 hex> from the template
# below. It is the scanner's own artifact, not a customer stack.
MARKER_NAME_PATTERN = re.compile(r'^ssv2-[0-9a-f]{12}$')
MARKER_DESCRIPTION_PREFIX = '[aws-gh-ss-v2]'
# Text appended to the marker stack Description inside a quoted YAML scalar.
SAFE_DESCRIPTION_SUFFIX = re.compile(r'[ A-Za-z0-9._:-]{0,128}')


def is_marker_stack(stack):
    """True for a Service Screener marker stack: a generated name and the marker template's description."""
    return (
        MARKER_NAME_PATTERN.match(str(stack.get('StackName') or '')) is not None
        and str(stack.get('Description') or '').startswith(MARKER_DESCRIPTION_PREFIX)
    )

## Class name decided by Sarika
class CfnTrail():
    additionalDesc = None
    def __init__(self):
        self.stackName = None
        self.cfnTemplate = "zNullResourcesCfn.yml"
        self.stackPrefix = "ssv2-"
        self.defaultRegion = "us-east-1"
        self.ymlBody='''
AWSTemplateFormatVersion: '2010-09-09'
Description: '{} Service Screener V2{}'

Conditions:
  HasNot: !Equals [ 'true', 'false' ]
 
# dummy (null) resource, never created
Resources:
  NullResource:
    Type: 'Custom::NullResource'
    Condition: HasNot 
'''
        self.ymlBodyOutput='''
Outputs:
  ExportsStackName:
    Value: !Ref 'AWS::StackName'
    Export:
      Name: !Sub 'ExportsStackName-${AWS::StackName}'
'''

        # self.boto3init()
        
    def boto3init(self, additionalDesc = None):
        self.bConfig = bConfig(
            region_name = self.getRegion()
        )
        
        ssBoto = Config.get('ssBoto', None)
        self.cfClient = ssBoto.client('cloudformation', config=self.bConfig)

        if additionalDesc is not None and SAFE_DESCRIPTION_SUFFIX.fullmatch(str(additionalDesc)) is None:

            raise ValueError('Marker stack description may only contain letters, digits, spaces and . _ : -')

        self.additionalDesc = additionalDesc
        
    def createStack(self):
        try:
            yml = self.ymlBody.format(MARKER_DESCRIPTION_PREFIX, self.additionalDesc) + self.ymlBodyOutput
            self.cfClient.create_stack(
                StackName=self.getStackName(),
                TemplateBody=yml
            )
            msg = "Empty CF stacked created successfully, name:" + self.getStackName()
            _info(msg, alwaysPrint=True)
        
        except botocore.exceptions.ClientError as e:
            ecode = e.response['Error']['Code']
            emsg = e.response['Error']['Message']
            print(ecode, emsg)
            print("----")
            sys.exit("Please grant cloudformation:CreateStack permission to the user and retry")
    
    def deleteStack(self):
        try:
            self.cfClient.delete_stack(
                StackName=self.getStackName()
            )
            msg = "Empty CF stacked deletion requested successfully, name:" + self.getStackName()
            _info(msg, alwaysPrint=True)
            return True
        except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError) as error:
            _warn(
                "Unable to delete temporary CF stack {}: {}".format(
                    self.getStackName(), error
                ),
                forcePrint=True,
            )
            return False
    
    def getStackName(self):
        if self.stackName == None:
            self.stackName = self.stackPrefix + uuid.uuid4().hex[0:12]
        
        return self.stackName
    
    def getRegion(self):
        allRegions = Config.get('PARAMS_REGION_ALL')
        if allRegions == True:
            r = self.defaultRegion
        else:
            params = Config.get("_SS_PARAMS")
            regions = params['regions'].split(',')
            r = regions[0]
        
        return r