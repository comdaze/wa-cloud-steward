#!/bin/sh
# Entrypoint of the scheduler image (see Dockerfile). Runs one scan and uploads
# the workbooks and output.zip to S3_OUTPUT_BUCKET/CONFIG_ID/<YYYYMMDD>/.
set -u

cd /app

crossAccountsParam=''
if [ -n "${CROSSACCOUNTS:-}" ]; then
    if printf '%s' "$CROSSACCOUNTS" | python3 -c 'import json, sys; json.load(sys.stdin)' 2>/dev/null; then
        echo "Valid JSON"
        # The file holds the ExternalIds: owner-only permissions, written verbatim.
        (umask 077 && printf '%s\n' "$CROSSACCOUNTS" > crossAccounts.json)
        crossAccountsParam=' --crossAccounts 1 '
    else
        echo "Invalid JSON, will run without cross account"
    fi
fi

# PARAMS is word-split below, so accept only the shape the config Lambda builds:
# --regions <codes|ALL> [--services <names>]
PARAMS="${PARAMS:-}"
if ! printf '%s' "$PARAMS" | grep -Eq '^--regions [A-Za-z0-9,-]+( --services [A-Za-z0-9,]+)?$'; then
    echo "Refusing to run: unexpected PARAMS value"
    exit 1
fi

# Check if need to run for ALL regions
if echo "$PARAMS" | grep -q "ALL"; then
    echo "y" | python3 main.py $PARAMS $crossAccountsParam --workerCounts 8
else
    python3 main.py $PARAMS $crossAccountsParam --workerCounts 8
fi

if [ ! -f output.zip ]; then
    echo "Scan produced no output.zip; nothing to upload"
    exit 1
fi

# Upload with boto3 (already installed for the scanner) instead of the AWS CLI:
#   <CONFIG_ID>/<date>/<account>/workItem.xlsx and <CONFIG_ID>/<date>/<date>.output.zip
CURRENT_DATE=$(date +"%Y%m%d")
python3 - "$CURRENT_DATE" <<'PY'
import os
import sys
from pathlib import Path

import boto3

date = sys.argv[1]
bucket = os.environ['S3_OUTPUT_BUCKET']
config_id = os.environ['CONFIG_ID']
s3 = boto3.client('s3')
for account_dir in sorted(Path('adminlte/aws').iterdir()):
    workbook = account_dir / 'workItem.xlsx'
    if account_dir.name == 'res' or not workbook.is_file():
        continue
    s3.upload_file(str(workbook), bucket, '{}/{}/{}/workItem.xlsx'.format(config_id, date, account_dir.name))
    print('Added {}'.format(account_dir.name))
s3.upload_file('output.zip', bucket, '{}/{}/{}.output.zip'.format(config_id, date, date))
PY
