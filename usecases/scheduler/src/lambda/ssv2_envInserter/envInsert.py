import boto3
import os
import json
from botocore.exceptions import ClientError


## Environment Variables
## Initialize
deploy_region = os.environ['SSV2_REGION']
ddb_name = os.environ['DDB_NAME']
frequency = os.environ['FREQUENCY']
regions = os.environ['REGIONS']
emails = os.environ['EMAILS']
services = os.environ['SERVICES']
item_name = os.environ['CONFIG_ID']
cross_accounts = os.environ['CROSSACCOUNTS']

ddb = boto3.client('dynamodb', region_name=deploy_region)

def lambda_handler(event, context):
    # The config Lambda rejects plain ExternalIds; keep them out of this function's
    # environment and the table, and reference a Secrets Manager secret instead.
    if cross_accounts.strip():
        doc = json.loads(cross_accounts)
        entries = [doc.get('general') or {}] + list((doc.get('accountLists') or {}).values())
        if any('ExternalId' in (entry or {}) for entry in entries):
            return {'statusCode': 400, 'body': json.dumps('Use ExternalIdSecret, not a plain ExternalId')}
    email_list = split_string(emails)
    service_list = split_string(services)
    region_list = split_string(regions)

    # Format the item
    item = {
        "name": {"S": item_name},
        "emails": {"SS": email_list},
        "services": {"SS": service_list},
        "regions": {"SS": region_list},
        "frequency": {"S": frequency},
        "crossAccounts": {"S": cross_accounts}
    }

    # Insert the item into the table
    try:
        response = ddb.put_item(
            TableName = ddb_name,
            Item=item
        )
        return {
            'statusCode': 200,
            'body': json.dumps('Item inserted successfully'),
            'response': response
        }
    except ClientError as e:
        print(e.response['Error']['Message'])
        return {
            'statusCode': 500,
            'body': json.dumps('Error inserting item into DynamoDB')
        }

def split_string(input_string):
    # Remove any leading or trailing whitespace and split by comma
    result = [item.strip() for item in input_string.split(',')]
    return result

print(lambda_handler("",""))