import boto3
import json
from datetime import datetime
from dateutil.relativedelta import relativedelta
import os
import re
import shutil
import tempfile
import openpyxl
import logging

## Initialization
SnsEmailSubject = "[AWS] Service Screener Scheduler Report"
SnsEmailBodyPrefix = "Here is your Service Screener report.\n\n"
snsPrefix = os.environ['SSV2_SNSARN_PREFIX']


successResp = {
    'statusCode': 200,
    'body': 'success'
}

currentResults = {}
previousResults = {}
accounts = {}

# Same configId rule as the config updater; S3 keys are <configId>/<YYYYMMDD>/...
CONFIG_ID_PATTERN = re.compile(r'^[A-Za-z0-9_-]{1,46}$')
DATE_PATTERN = re.compile(r'^\d{8}$')
ACCOUNT_PATTERN = re.compile(r'^\d{12}$')

SHEETS_TO_SKIP = ['Info', 'Appendix']

def resetState():
    """Clear module-level results. Lambda reuses warm environments across configs,
    so state left over from another config's run must never reach this report."""
    currentResults.clear()
    previousResults.clear()
    accounts.clear()

def lambda_handler(event, context):
    resetState()
    record = event['detail']
    region = event['region']
    targetBucket = record['bucket']['name']
    targetObject = record['object']['key']
    
    s3 = boto3.client('s3', region_name=region)
    sns = boto3.client('sns', region_name=region)
    
    filepath = targetObject.split('/')
    if len(filepath) != 3:
        return {'statusCode': 400, 'body': 'Unexpected object key'}
    configId = filepath[0]
    currentDate = filepath[1]
    if CONFIG_ID_PATTERN.fullmatch(configId) is None or DATE_PATTERN.fullmatch(currentDate) is None:
        return {'statusCode': 400, 'body': 'Unexpected object key'}

    for key in listKeys(s3, targetBucket, configId + '/' + currentDate + '/'):
        parsed = workbookKey(key, configId)
        if parsed:
            accounts[parsed[1]] = {'currentRun': currentDate}

    # find latest available files
    currentDateObj = datetime.strptime(currentDate, '%Y%m%d').date()
    for x in range(3):
        prefixSearch = (currentDateObj - relativedelta(months=x)).strftime("%Y%m")
        keys = listKeys(s3, targetBucket, configId + '/' + prefixSearch)
        # Newest first: keys sort by date because the date is a fixed-width segment.
        for key in sorted(keys, reverse=True):
            parsed = workbookKey(key, configId)
            if not parsed:
                continue
            runDate, acct = parsed
            if acct in accounts and accounts[acct].get('previousRun') is None and runDate < currentDate:
                accounts[acct]['previousRun'] = runDate

        if checkIfPreviousScanFound() == True:
            break

    html = []
    for acct, info in accounts.items():
        html.append("\n AccountId: {} \n".format(acct))
        html.append( processXlsx(s3, targetBucket, configId, acct, info) )
    
    res = sendSnsEmail(sns, configId, html)
    if res[0] == False:
        return  {
            'statusCode': 500,
            'body': res[1]
        }

    return successResp

def listKeys(s3, bucket, prefix):
    keys = []
    for page in s3.get_paginator('list_objects_v2').paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(item['Key'] for item in page.get('Contents', []) or [])
    return keys


def workbookKey(key, configId):
    """(date, account) for <configId>/<YYYYMMDD>/<12-digit account>/workItem.xlsx, else None."""
    parts = key.split('/')
    if (len(parts) != 4 or parts[0] != configId or parts[3] != 'workItem.xlsx'
            or DATE_PATTERN.fullmatch(parts[1]) is None or ACCOUNT_PATTERN.fullmatch(parts[2]) is None):
        return None
    return parts[1], parts[2]


def processXlsx(s3, targetBucket, configId, acct, info):
    # Each account is compared on its own workbooks only.
    currentResults.clear()
    previousResults.clear()
    tmpdir = tempfile.mkdtemp()
    try:
        currentPath = os.path.join(tmpdir, 'current.xlsx')
        latestObjname = "{}/{}/{}/workItem.xlsx".format(configId, info['currentRun'], acct)
        s3.download_file(targetBucket, latestObjname, currentPath)

        loadXlsx(currentPath, isCurrent=True)

        hasPreviousObj = False
        if 'previousRun' in info:
            hasPreviousObj = True
            previousPath = os.path.join(tmpdir, 'previous.xlsx')
            previousObjname = "{}/{}/{}/workItem.xlsx".format(configId, info['previousRun'], acct)
            s3.download_file(targetBucket, previousObjname, previousPath)
            loadXlsx(previousPath, isCurrent=False)

        compared = compareXlsx(hasPreviousObj)
        return formatCompared(compared, hasPreviousObj)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

def loadXlsx(filename, isCurrent):
    wb = openpyxl.load_workbook(filename)
    for sheetName in wb.sheetnames:
        if sheetName in SHEETS_TO_SKIP:
            continue

        results = []
        hcnt = 0
        tcnt = 0

        ws = wb[sheetName]
        for row in ws.iter_rows(min_row=2, values_only=True):
            _row = ['' if value is None else str(value) for value in row]
            if len(_row) < 6 or _row[0] == 'Region':
                continue

            if _row[4] == 'High':
                hcnt = hcnt + 1

            del _row[5]
            tcnt = tcnt + 1

            results.append('::'.join(_row))
            
        if isCurrent:
            currentResults[sheetName] = {'obj': results, 'High': hcnt, 'Total': tcnt}
        else:
            previousResults[sheetName] = {'obj': results, 'High': hcnt, 'Total': tcnt}

def compareXlsx(hasPreviousObj):
    data = []
    for sheets in currentResults:
        newFindings = []
        resolvedItems = []
        diffHigh = 0
        diffTotal = 0
        if hasPreviousObj:
            # A service that was not scanned last time has only new findings.
            previous = previousResults.get(sheets) or {'obj': [], 'High': 0, 'Total': 0}
            newFindings = sorted(set(currentResults[sheets]['obj']) - set(previous['obj']))
            resolvedItems = sorted(set(previous['obj']) - set(currentResults[sheets]['obj']))

            diffHigh = currentResults[sheets]['High'] - previous['High']
            diffTotal = currentResults[sheets]['Total'] - previous['Total']
        
        nf = ""
        ri = ""
        if len(newFindings):
            nf = " -- " + ("\n -- ").join(newFindings)

        if len(resolvedItems):
            ri = " -- " + ("\n -- ").join(resolvedItems)

        data.append([
            sheets,
            currentResults[sheets]['High'],
            currentResults[sheets]['Total'],
            diffHigh,
            diffTotal,
            nf,
            ri,
            len(newFindings),
            len(resolvedItems)
        ])
        # Counts only: finding rows name resources and stay out of CloudWatch Logs.
        logging.info('%s: %d new, %d resolved', sheets, len(newFindings), len(resolvedItems))

    return data

def formatCompared(compared, hasPreviousObj):
    row = []
    news = []
    resolved = []
    totalNew = 0
    totalResolved = 0
    for trow in compared:
        tmsg = ""
        tmsg = "{}: HIGH={} | TOTAL={}".format(trow[0], trow[1], trow[2])
        if hasPreviousObj:
            tmsg  = tmsg + " | DIFFHIGH={} | TOTALDIFF={}".format(trow[3], trow[4])
            if len(trow[5]):
                totalNew = totalNew + trow[7]
                news = news + [trow[5]]
            
            if len(trow[6]):
                totalResolved = totalResolved + trow[8]
                resolved = resolved + [trow[6]]

        row.append(tmsg)

    html = "\n".join(row)
    html = html + "\n\n"
    html = html + "\nNew Findings ({}):\n".format(totalNew)
    html = html + ''.join(news)
    html = html + "\n\n"
    html = html + "\nResolved ({}):\n".format(totalResolved)
    html = html + "\n -- ".join(resolved)

    return html


# Not in used, SNS does not support HTML unless pairing it with SES
def formatComparedHTML(compared, hasPreviousObj):

    template = "<table><thead><tr>{}</tr></thead><tbody>{}</tbody></table>"

    thead = ["Services", "# High", "# Total"]
    if hasPreviousObj:
        thead.append('# High (diff)')
        thead.append('# Total (diff)')
        thead.append("New Findings")
        thead.append("Resolved")

    theadHTML = ''.join(["<th>{}</th>".format(x) for x in thead])
    
    tbodyHTML = []
    for row in compared:
        trow = [row[0], row[1], row[2]]
        if hasPreviousObj:
            trow.append(row[3])
            trow.append(row[4])
            trow.append(row[5])
            trow.append(row[6])
        
        tbodyStr = ''.join(["<td>{}</td>".format(x) for x in trow])
        tbodyHTML.append("<tr>{}</tr>".format(tbodyStr))
    
    tbodyHTML = ''.join(tbodyHTML)
    return template.format(theadHTML, tbodyHTML)

def checkIfPreviousScanFound():
    for acct, info in accounts.items():
        if not info.get('previousRun'):
            return False

    return True
    pass

def findTopicArn(sns, topicName):
    """Return the ARN of the topic named exactly topicName. A substring match would
    deliver config "dev" results to the subscribers of config "dev2"."""
    args = {}
    while True:
        resp = sns.list_topics(**args)
        for tp in resp.get('Topics', []):
            if tp['TopicArn'].split(':')[-1] == topicName:
                return tp['TopicArn']
        if not resp.get('NextToken'):
            return None
        args['NextToken'] = resp['NextToken']

def sendSnsEmail(sns, configId, html):
    topic = snsPrefix + '-' + configId
    found = findTopicArn(sns, topic)
    topicArn = [found] if found else []

    if len(topicArn) == 0:
        return [False, 'No SNS topic found']

    sns.publish(
        TopicArn=topicArn[0],
        Message= SnsEmailBodyPrefix + ''.join(html),
        Subject= SnsEmailSubject
    )

    return [True, 'Sent']


#with open('sampleS3Event.json', 'r') as f:
#    event = json.load(f)

# output = lambda_handler(event, '')
# print(output)