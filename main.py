import time
import atexit
import faulthandler
import signal
import os
import shutil
import json
import locale
import re
import logging
import sys
import csv
from datetime import datetime
from sys import platform

if platform == 'darwin':
    from multiprocess import Pool
else:
    from multiprocessing import Pool

import boto3

# `kill -USR1 <pid>` prints every thread's Python stack to stderr (the scan log),
# to see where a scan that stopped making progress is waiting.
if hasattr(signal, 'SIGUSR1'):
    faulthandler.register(signal.SIGUSR1, all_threads=True)

from utils.Config import Config
import utils.Config as cfg
from utils.Checkpoint import Checkpoint
from utils.ArguParser import ArguParser
from utils.CfnTrail import CfnTrail
from utils.ScanLock import ScanLock
from utils.CrossAccountsValidator import CrossAccountsValidator
from utils.SuppressionsManager import SuppressionsManager
from utils.Tools import _info, _warn
import constants as _C
from utils.AwsPartition import get_partition, get_global_region, resolve_session_region
from utils.AwsRegionSelector import AwsRegionSelector
from Screener import Screener
from utils.CustomPage.CustomPage import CustomPage

def setup_logging():
    """Setup logging to capture all output to a timestamped log file"""
    # Create timestamp for log filename
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    log_filename = f"ssv2-{timestamp}.log"
    
    # Create logs directory if it doesn't exist and restrict it to this user.
    if os.path.islink('logs'):
        raise RuntimeError('logs is a symbolic link; refusing to write scan logs through it')
    os.makedirs('logs', mode=0o700, exist_ok=True)
    os.chmod('logs', 0o700)
    log_filepath = os.path.join('logs', log_filename)
    descriptor = os.open(log_filepath, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    if hasattr(os, 'fchmod'):
        os.fchmod(descriptor, 0o600)
    os.close(descriptor)
    
    # Create a custom logger that captures print statements without buffering
    class TeeOutput:
        def __init__(self, original_stdout, log_file_path):
            self.original_stdout = original_stdout
            self.log_file_path = log_file_path
            
        def write(self, message):
            # Write to original stdout immediately (console)
            self.original_stdout.write(message)
            self.original_stdout.flush()
            
            # Also write to log file immediately (no buffering)
            if message.strip():  # Only log non-empty messages
                try:
                    with open(self.log_file_path, 'a', encoding='utf-8') as log_file:
                        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                        log_file.write(f"{timestamp} - {message.strip()}\n")
                        log_file.flush()  # Force immediate write to disk
                except Exception:
                    # Console output already succeeded; logging is best-effort.
                    return
                
        def flush(self):
            self.original_stdout.flush()
    
    # Redirect stdout to capture print statements
    sys.stdout = TeeOutput(sys.stdout, log_filepath)
    
    # Write initial log entries
    print(f"=== Service Screener v2 - Scan Started ===")
    print(f"Log file: {log_filepath}")
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 50)
    
    return log_filepath

def number_format(num, places=2):
    return locale.format_string("%.*f", (places, num), True)

def collect_fork_results(contexts, serviceStat, scanned):
    """Collect scan results from __fork directory files into contexts and stats"""
    hasGlobal = False
    for file in os.listdir(_C.FORK_DIR):
        if file[0] == '.' or file == _C.SESSUID_FILENAME or file == 'tail.txt' or file == 'error.txt' or file == 'empty.txt' or file == 'all.csv' or file[0:10] == 'CustomPage':
            continue
        if os.path.isdir(os.path.join(_C.FORK_DIR, file)):
            continue
        f = file.split('.')
        if len(f) == 2:
            if f[0] not in contexts:
                contexts[f[0]] = {}
            contexts[f[0]]['results'] = json.loads(open(_C.FORK_DIR + '/' + file).read())
        elif f[1] in ("coverage", "evaluation"):
            continue
        elif f[1] == "charts":
            if f[0] not in contexts:
                contexts[f[0]] = {}
            contexts[f[0]]['charts'] = json.loads(open(_C.FORK_DIR + '/' + file).read())
        else:
            cnt, rules, exceptions, timespent = list(json.loads(open(_C.FORK_DIR + '/' + file).read()).values())
            serviceStat[f[0]] = cnt
            scanned['resources'] += cnt
            scanned['rules'] += rules
            scanned['exceptions'] += exceptions
            scanned['timespent'] += timespent
            if f[0] in Config.GLOBAL_SERVICES:
                hasGlobal = True
    return hasGlobal

def collect_coverage_gaps():
    """Read per-service coverage gaps (checks that could not run) from __fork."""
    gaps = []
    for file in sorted(os.listdir(_C.FORK_DIR)):
        if not file.endswith('.coverage.json'):
            continue
        try:
            with open(os.path.join(_C.FORK_DIR, file), encoding='utf-8') as source:
                gaps.extend(json.load(source))
        except (OSError, ValueError) as e:
            _warn(f"Could not read coverage gaps from {file}: {e}")
    return gaps

def process_custom_pages(customPage, services, disable_custom_pages):
    """Process CustomPage data collection (TA, COH) and store results in Config"""
    if disable_custom_pages:
        _info("CustomPage processing disabled via --disable-custom-pages flag")
        Config.set('custom_page_data', {})
        return
    
    _info("Processing CustomPage data collection...")
    try:
        _info("Building CustomPage data (TA, COH) - this happens after all service scans are complete")
        customPage.buildPage()
        _info("CustomPage processing completed successfully")
        
        customPageData = customPage.getCustomPageData()
        if customPageData:
            _info(f"CustomPage data available for: {list(customPageData.keys())}")
            Config.set('custom_page_data', customPageData)
    except Exception as e:
        _warn(f"CustomPage processing failed: {str(e)}")
        Config.set('custom_page_data', {})

def run_content_enrichment(enable_enrichment, enrichment_categories, enrichment_timeout, serviceStat, contexts):
    """Fetch and process AWS content enrichment data for beta UI"""
    if not enable_enrichment:
        _info("Content enrichment disabled (not in beta mode)")
        Config.set('enriched_content_data', '{"contentData": {}, "metadata": {}, "userPreferences": {}}')
        Config.set('content_enrichment_enabled', False)
        return
    
    try:
        from utils.ContentEnrichment import ContentAggregator, ContentProcessor, RelevanceEngine
        from utils.ContentEnrichment.models import UserContext
        
        detected_services = list(serviceStat.keys()) if serviceStat else []
        
        scan_findings = []
        for service, data in contexts.items():
            if 'results' in data:
                for result in data['results']:
                    if isinstance(result, dict) and result.get('status') in ['FAIL', 'WARN']:
                        scan_findings.append({
                            'service': service,
                            'category': result.get('category', 'general'),
                            'severity': result.get('status', 'INFO')
                        })
        
        user_context = UserContext(
            detected_services=detected_services,
            scan_findings=scan_findings
        )
        
        _info(f"Fetching AWS best practices and security insights (this may take 10-15 seconds)...")
        _info(f"Content enrichment: Processing {len(detected_services)} detected services...")
        
        requested_categories = [cat.strip() for cat in enrichment_categories.split(',')]
        
        content_aggregator = ContentAggregator(timeout=int(enrichment_timeout), max_retries=2)
        content_processor = ContentProcessor()
        relevance_engine = RelevanceEngine()
        
        raw_content = content_aggregator.fetch_aws_content()
        
        processed_content = {}
        total_items = 0
        
        for category, items in raw_content.items():
            if category not in requested_categories:
                continue
            
            processed_items = []
            for item in items:
                processed_item = content_processor.process_single_item(item)
                if processed_item:
                    relevance_score = relevance_engine.calculate_relevance(processed_item, user_context)
                    processed_item.relevance_score = relevance_score
                    processed_items.append(processed_item)
            
            filtered_items = content_aggregator.filter_by_services(processed_items, detected_services)
            prioritized_items = relevance_engine.prioritize_content(filtered_items, user_context)
            
            processed_content[category] = prioritized_items[:10]
            total_items += len(processed_content[category])
        
        enriched_content_data = content_aggregator.serialize_for_html(processed_content, detected_services)
        
        _info(f"✓ Content enrichment complete: {total_items} relevant items found")
        Config.set('enriched_content_data', enriched_content_data)
        Config.set('content_enrichment_enabled', True)
        
    except Exception as e:
        _warn(f"Content enrichment failed: {str(e)}")
        try:
            from utils.ContentEnrichment.error_handler import ContentEnrichmentErrorHandler
            error_handler = ContentEnrichmentErrorHandler()
            enriched_content_data = error_handler.create_empty_enrichment_data(detected_services)
            Config.set('enriched_content_data', enriched_content_data)
            Config.set('content_enrichment_enabled', False)
        except Exception as fallback_error:
            _warn(f"Failed to create fallback enrichment data: {str(fallback_error)}")
            Config.set('enriched_content_data', '{"contentData": {}, "metadata": {}, "userPreferences": {}}')
            Config.set('content_enrichment_enabled', False)

scriptStartTime = time.time()
_cli_options = ArguParser.Load()

# Scan artifacts (api-raw.json, api-full.json, HTML pages, workbooks, checkpoints) hold
# the full evidence of the scanned accounts: create every file owner-only (0600/0700).
os.umask(0o077)

# The scanner uses shared __fork, adminlte, and output.zip paths. Prevent two
# direct, skill, or batch invocations from overwriting each other's evidence.
_scan_lock = ScanLock(_C.ROOT_DIR)
_scan_lock.acquire()
atexit.register(_scan_lock.release)

# Setup logging to capture all output to timestamped log file
log_filepath = setup_logging()

debugFlag = _cli_options['debug']
# feedbackFlag = _cli_options['feedback']
# testmode = _cli_options['dev']
testmode = _cli_options['ztestmode']
filters = _cli_options['tags']
crossAccounts = _cli_options['crossAccounts']
workerCounts = _cli_options['workerCounts']
beta = _cli_options['beta']
suppress_file = _cli_options['suppress_file']
sequential = _cli_options['sequential']
disable_custom_pages = _cli_options['disable_custom_pages']
resume = _cli_options['resume']

# print(crossAccounts)
DEBUG = True if debugFlag in _C.CLI_TRUE_KEYWORD_ARRAY or debugFlag is True else False
testmode = True if testmode in _C.CLI_TRUE_KEYWORD_ARRAY or testmode is True else False
crossAccounts = True if crossAccounts in _C.CLI_TRUE_KEYWORD_ARRAY or crossAccounts is True else False
beta = True if beta in _C.CLI_TRUE_KEYWORD_ARRAY or beta is True else False
disable_custom_pages = True if disable_custom_pages in _C.CLI_TRUE_KEYWORD_ARRAY or disable_custom_pages is True else False
## Tri-state: None means --resume wasn't specified, so Checkpoint auto-detects and may prompt.
if resume is not None:
    resume = True if resume in _C.CLI_TRUE_KEYWORD_ARRAY or resume is True else False
_cli_options['crossAccounts'] = crossAccounts

# Optional pin of the account the credentials must resolve to (single-account scans).
expectedAccountOption = str(_cli_options.get('expectedAccount') or '').strip()
if expectedAccountOption:
    if not re.fullmatch(r'\d{12}', expectedAccountOption):
        print('--expectedAccount must be a 12-digit account ID')
        exit(2)
    if crossAccounts:
        print('--expectedAccount pins one account and cannot be combined with --crossAccounts 1')
        exit(2)

# Content enrichment is automatically enabled with beta features
enable_enrichment = beta
enrichment_categories = "security-reliability,ai-ml-genai,best-practices"
enrichment_timeout = 30

# <TODO> analyse the impact profile switching
_AWS_OPTIONS = {
    'signature_version': Config.AWS_SDK['signature_version']
}

Config.init()
Config.set('_AWS_OPTIONS', _AWS_OPTIONS)
Config.set('DEBUG', DEBUG)

# Load suppressions if a file is provided (AFTER Config.init())
if suppress_file:
    suppressions_manager = SuppressionsManager()
    if suppressions_manager.load_suppressions(suppress_file):
        Config.set('suppressions_manager', suppressions_manager)
Config.set('beta', beta)
# Cloudscape is a separate switch; unset, it follows --beta as upstream did.
from utils.OutputGenerator import cloudscape_enabled
cloudscape = cloudscape_enabled(_cli_options.get('cloudscape'), beta)
Config.set('cloudscape', cloudscape)
Config.set('disable_custom_pages', disable_custom_pages)
Config.set("_SS_PARAMS", _cli_options)

profile = _cli_options['profile']
baseSessionArgs = {}
if profile is not False:
    baseSessionArgs['profile_name'] = profile

configuredRegion = boto3.Session(**baseSessionArgs).region_name
defaultSessionRegion = resolve_session_region(_cli_options['regions'], configuredRegion)
boto3args = dict(baseSessionArgs, region_name=defaultSessionRegion)

Config.set('AWS_PARTITION', get_partition(defaultSessionRegion))
Config.set('GLOBAL_REGION', get_global_region(defaultSessionRegion))
defaultBoto3 = boto3.Session(**boto3args)

rolesCred = {}
if crossAccounts == True:
    _info('Cross Accounts requested, validating necessary configurations...')
    cav = CrossAccountsValidator(defaultBoto3)
    cav.checkIfNonDefaultRegionsInParams(_cli_options['regions'])
    cav.setIamGlobalEndpointTokenVersion()
    try:
        cav.runValidation()
    finally:
        # The token version is an account-wide setting: restore it even when validation fails.
        cav.resetIamGlobalEndpointTokenVersion()
    if cav.isValidated() == False:
        print('CrossAccountsFlag=True but failed to validate, exit...')
        exit()
    
    if cav.checkIfIncludeThisAccount():
        rolesCred['default'] = {}
    
    tmp = cav.getCred()
    rolesCred.update(tmp)
else:
    rolesCred = {'default': {}}

## Cleanup existing static resources if any
for file in os.listdir(_C.ADMINLTE_DIR):
    if file.isnumeric() == True:
        shutil.rmtree(_C.ADMINLTE_DIR + '/' + file)

acctLoop = 0
CfnTrailObj = CfnTrail()

for acctId, cred in rolesCred.items():
    acctLoop = acctLoop + 1
    # Custom pages (TA, COH, ...) hold clients and cached data for one account only.
    CustomPage.resetPages()
    # Dashboard counters (utils.Config.dashboard) are per account as well.
    cfg.dashboard.clear()
    flagSkipPromptForRegionConfirmation = True
    if acctLoop == 1:
        flagSkipPromptForRegionConfirmation = False
    
    tcred = cred.copy()
    tcred['region_name'] = defaultSessionRegion
    aid = acctId
    if acctId == 'default':
        aid = 'Current Account'
    
    
    if acctId != 'default':
        newSess = boto3.session.Session(**tcred)
        Config.set('ssBoto', newSess)
        Config.set('ssBotoKwargs', tcred)
    else:
        Config.set('ssBoto', defaultBoto3)
        Config.set('ssBotoKwargs', boto3args)

    
    Config.set('scanned', {'resources': 0, 'rules': 0, 'exceptions': 0})
    if _cli_options['regions'] == None:
        print("--regions option is not present. Generating region list...")
        
        regions = AwsRegionSelector.prompt_for_region(flagSkipPromptForRegionConfirmation)
        if not regions or len(regions.split(',')) == 0:
            print("No valid region(s) selected. Exiting.")
            exit()
        
        # Set back to cli options
        _cli_options['regions'] = regions
    
    # Support --services ALL as a synonym for the full default services list
    # (mirrors the --regions ALL behavior below).
    if isinstance(_cli_options['services'], str) and _cli_options['services'].strip().upper() == 'ALL':
        _cli_options['services'] = ArguParser.CLI_ARGUMENT_RULES['services']['default']
        print("--services ALL detected. Using full default services list.")

    services = _cli_options['services'].split(',')
    regions = _cli_options['regions'].split(',')
    
    Config.set('PARAMS_REGION_ALL', False)
    if regions[0] == 'ALL':
        Config.set('PARAMS_REGION_ALL', True)
        # regions = AwsRegionSelector.get_all_enabled_regions(True)
        ## Can pass in True for RegionSelector to skip prompt
        regions = AwsRegionSelector.get_all_enabled_regions(flagSkipPromptForRegionConfirmation)
    
    
    if acctLoop == 1:
        Config.set('REGIONS_SELECTED', regions)

        manifestFilters = filters if isinstance(filters, list) else ([] if filters in (False, None) else [filters])
        manifest = Checkpoint.buildManifest(services, regions, manifestFilters, crossAccounts, list(rolesCred.keys()))
        Checkpoint.prepareForRun(resume, manifest)


    frameworks = []
    if len(_cli_options['frameworks']) > 0:
        frameworks = _cli_options['frameworks'].split(',')
    
    tempConfig = _AWS_OPTIONS.copy();
    tempConfig['region'] = regions[0]
    
    Config.setAccountInfo(tempConfig)
    acctInfo = Config.get('stsInfo')
    expected_account = os.environ.get('SERVICE_SCREENER_EXPECTED_ACCOUNT') or expectedAccountOption or None
    expected_partition = os.environ.get('SERVICE_SCREENER_EXPECTED_PARTITION')
    actual_partition = str(acctInfo.get('Arn') or '').split(':')[1]
    if expected_account and acctInfo.get('Account') != expected_account:
        raise RuntimeError(
            'Resolved AWS account {} does not match expected account {}'.format(
                acctInfo.get('Account'), expected_account
            )
        )
    if expected_partition and actual_partition != expected_partition:
        raise RuntimeError(
            'Resolved AWS partition {} does not match expected partition {}'.format(
                actual_partition, expected_partition
            )
        )
    print("")
    print("=================================================")
    print("Processing the following account id: " + acctInfo['Account'])
    print("=================================================")
    print("")

    # Initialize per-run slow-checks log. Overwritten on each scan start;
    # Evaluator.runSingleCheck / Evaluator.run() append rows when a check
    # takes >= 3s. Path is stored in Config so drivers can find it.
    try:
        slow_log_dir = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
        if slow_log_dir:
            os.makedirs(slow_log_dir, exist_ok=True)
            slow_log_path = os.path.join(slow_log_dir, 'slow_checks.log')
            with open(slow_log_path, 'w', encoding='utf-8', newline='') as _slf:
                csv.writer(_slf).writerow(['service', 'resource', 'check', 'duration_s'])
            Config.set('slow_log_path', slow_log_path)
    except Exception as _e:
        _warn(f"Could not initialize slow_checks.log: {_e}")
    
    ## Build List of Accounts for dropdown...
    if acctLoop == 1:
        listOfAccts = []
        if acctId == 'default':
            listOfAccts.append(acctInfo['Account'])
        
        for tacctId, tcred in rolesCred.items():
            if tacctId != 'default':
                listOfAccts.append(tacctId)
            
        Config.set('ListOfAccounts', listOfAccts)
    
    contexts = {}
    charts = {}
    serviceStat = {}
    # GLOBALRESOURCES = []
    
    oo = Config.get('_AWS_OPTIONS')
    
    ## Added mpeid to CFStack
    mpeid = None
    otherParams = _cli_options.get('others', None)
    if otherParams is not None:
        try:
            oparams = json.loads(otherParams)
            mpeInfo = oparams.get('mpe', None)
            if mpeInfo is not None:
                mpeid = mpeInfo.get('id', None)
        except json.JSONDecodeError as e:
            print("Unable to read --others parameters, invalid JSON format provided")
            print(f"Error decoding JSON: {e}")
            exit()

    if testmode == False:
        cfnAdditionalStr = None
        if mpeid is not None:
            # The id is written into the marker stack template, so only plain identifiers are accepted.
            if re.fullmatch(r'[A-Za-z0-9._-]{1,64}', str(mpeid)):
                cfnAdditionalStr = " --mpeid:{}".format(mpeid)
            else:
                _warn('Ignoring --others mpe.id: only letters, digits, ".", "_" and "-" (up to 64) are allowed')
        CfnTrailObj.boto3init(cfnAdditionalStr)
        CfnTrailObj.createStack()
    
    overallTimeStart = time.time()
    # os.chdir('__fork')
    directory = '__fork'
    if not os.path.exists(directory):
        os.mkdir(directory)
    
    files_in_directory = os.listdir(directory)
    filtered_files = [file for file in files_in_directory if (file.endswith(".json") or file=='all.csv')]
    for file in filtered_files:
        path_to_file = os.path.join(directory, file)
        os.remove(path_to_file)
    
    with open(directory + '/tail.txt', 'w') as fp:
        pass
    
    special_services = {'iam', 's3'}
    input_ranges = {}

    ## Make IAM and S3 to be separate pool
    if 'iam' in services:
        input_ranges['iam'] = ('iam', regions, filters)

    input_ranges.update({service: (service, regions, filters) for service in services if service not in special_services})

    if 's3' in services:
        input_ranges['s3'] = ('s3', regions, filters)

    input_ranges = list(input_ranges.values())

    try:
        if sequential:
            # Run sequentially to avoid macOS hanging issues
            for input_range in input_ranges:
                Screener.scanByService(*input_range)
        else:
            # Run in parallel (default behavior)
            pool = Pool(processes=int(workerCounts))
            try:
                pool.starmap(Screener.scanByService, input_ranges)
            finally:
                pool.close()
                pool.join()
    finally:
        if testmode == False and not CfnTrailObj.deleteStack():
            raise RuntimeError('Failed to delete the temporary Service Screener marker stack')
    
    # Initialize CustomPage for cost optimization and other custom features
    customPage = CustomPage()
    _info(f"CustomPage initialized with pages: {customPage.getRegistrar()}")
    
    # Reset CustomPage output for clean start
    for service in services:
        customPage.resetOutput(service)
    
    ## <TODO>
    ## parallel logic to be implement in Python
    scanned = {
        'resources': 0,
        'rules': 0,
        'exceptions': 0,
        'timespent': 0
    }
    
    inventory = {}
    
    hasGlobal = False
    hasGlobal = collect_fork_results(contexts, serviceStat, scanned)
    Config.set('COVERAGE_GAPS', collect_coverage_gaps())
    
    timespent = round(time.time() - overallTimeStart, 3)
    scanned['timespent'] = timespent
    Config.set('SCREENER-SUMMARY', scanned)
    
    print("Total Resources scanned: " + str(number_format(scanned['resources'])) + " | No. Rules executed: " + str(number_format(scanned['rules'])))
    print("Time consumed (seconds): " + str(timespent))
    
    from utils import ServiceAvailability
    ServiceAvailability.drain_gaps()
    process_custom_pages(customPage, services, disable_custom_pages)
    customPageGaps = ServiceAvailability.drain_gaps()
    for gap in customPageGaps:
        gap.setdefault('service', 'custom-pages')
    Config.set('COVERAGE_GAPS', Config.get('COVERAGE_GAPS', []) + customPageGaps)
    
    # Cleanup
    # os.chdir(_C.HTML_DIR)
    ACCTDIR = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
    
    filetodel = ACCTDIR + '/error.txt'
    if os.path.exists(filetodel):
        os.remove(filetodel)
        
    filetodel = ACCTDIR + '/all.csv'
    if os.path.exists(filetodel):
        os.remove(filetodel)
    
    directory = _C.ADMINLTE_DIR
    files_in_directory = os.listdir(directory)
    filtered_folders = [folder for folder in files_in_directory if folder.endswith("XX")]
    for folder in filtered_folders:
        path_to_folder = os.path.join(directory, folder)
        shutil.rmtree(path_to_folder)

    os.chdir(_C.ROOT_DIR)
    filetodel = _C.ROOT_DIR + '/output.zip'
    if os.path.exists(filetodel):
        os.remove(filetodel)
    
    
    ## Generate output
    uploadToS3 = False
    
    ## <TODO>
    ## Might be able breakdown the function further to leverage on multi-processing
    
    Config.set('cli_services', serviceStat)
    Config.set('cli_regions', regions)
    Config.set('cli_frameworks', frameworks)
    
    run_content_enrichment(enable_enrichment, enrichment_categories, enrichment_timeout, serviceStat, contexts)

    # Generate output using OutputGenerator (handles both legacy and Cloudscape)
    from utils.OutputGenerator import OutputGenerator
    from utils.Tools import _info, _warn
    
    beta_mode = Config.get('cloudscape', False)
    generator = OutputGenerator(beta_mode=beta_mode)

    if beta_mode:
        _info("Cloudscape enabled - Generating both AdminLTE (legacy) and Cloudscape UI...")
    else:
        _info("Generating AdminLTE HTML output...")
    
    try:
        report_ui = generator.generate(contexts, regions, frameworks)

        if report_ui.get('cloudscape'):
            _info("Both AdminLTE (index-legacy.html) and Cloudscape (index.html) generated successfully!")
        elif beta_mode:
            _warn("Only AdminLTE HTML was generated (index.html); the Cloudscape build failed.")
        else:
            _info("AdminLTE HTML generated successfully!")

    except Exception as e:
        _warn(f"Output generation failed: {e}")
        # Fallback to old method if OutputGenerator fails. It writes only
        # index.html, so AdminLTE Home links must point there.
        _warn("Falling back to legacy output generation...")
        Config.set('ADMINLTE_HOME_PAGE', 'index.html')
        Screener.generateScreenerOutput(contexts, hasGlobal, regions, uploadToS3)

    try:
        from utils.EvaluationReport import write_evaluation
        write_evaluation(_C.FORK_DIR, ACCTDIR, acctInfo['Account'], services)
    except Exception as e:
        _warn(f"api-evaluation.json was not written: {e}")
    
    # os.chdir(_C.FORK_DIR)
    filetodel = _C.FORK_DIR + '/tail.txt'
    if os.path.exists(filetodel):
        os.remove(filetodel)
    # os.system('rm -f tail.txt')
    
    src = _C.FORK_DIR + '/error.txt'
    if os.path.exists(src):
        dest = ACCTDIR + '/error.txt'
        os.rename(src, dest)
        
    src = _C.FORK_DIR + '/all.csv'
    if os.path.exists(src):
        dest = ACCTDIR + '/all.csv'
        os.rename(src, dest)
    

adminlteDir = _C.ADMINLTE_ROOT_DIR
shutil.make_archive('output', 'zip', adminlteDir)
os.chmod('output.zip', 0o600)

print("Pages generated, download \033[1;42moutput.zip\033[0m to view")
print("CloudShell user, you may use this path: \033[1;42m =====> \033[0m /tmp/service-screener-v2/output.zip \033[1;42m <===== \033[0m")

# Summarize slow-checks log if any entries beyond the header were written.
_slow_log_path = Config.get('slow_log_path')
if _slow_log_path and os.path.exists(_slow_log_path):
    try:
        with open(_slow_log_path, 'r', encoding='utf-8') as _slf:
            _n_slow = max(0, sum(1 for _ in _slf) - 1)  # exclude header
        if _n_slow > 0:
            print("Performance report: {} slow checks logged to {}".format(_n_slow, _slow_log_path))
    except Exception:
        pass  # nosec B110 — slow-check log init is best-effort

scriptTimeSpent = round(time.time() - scriptStartTime, 3)
print("@ Thank you for using {}, script spent {}s to complete @".format(Config.ADVISOR['TITLE'], scriptTimeSpent))

if beta:
    print("")
    print("\033[93m[-- ..... --] BETA MODE ENABLED [-- ..... --] \033[0m")
    print("Current Beta Features:")
    print("\033[96m  01/ API Buttons on each service html (Interactive GenAI functionality) \033[0m")
    print("\033[92m  02/ AWS Cloudscape Design System UI (Modern React-based interface; {}) \033[0m".format(
        'enabled' if cloudscape else 'disabled by --cloudscape 0'))
    print("\033[95m  03/ Content Enrichment (AWS best practices & security insights) \033[0m")
    print("\033[93m[-- ..... --] THANK YOU FOR TESTING BETA FEATURES [-- ..... --] \033[0m")
    print("")
    print("\033[94mStandard Features (Always Enabled):\033[0m")
    print("\033[94m  • Concurrent Mode: Parallel check execution for better performance\033[0m")
    print("\033[94m  • Enhanced TA Data: Advanced Trusted Advisor data generation\033[0m")
    print("\033[94m  • Use --sequential to disable concurrent mode if needed\033[0m")

# Log completion
print("=" * 50)
print(f"=== Service Screener v2 - Scan Completed ===")
print(f"Total execution time: {scriptTimeSpent}s")
print(f"Log saved to: {log_filepath}")
print(f"Completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 50)
