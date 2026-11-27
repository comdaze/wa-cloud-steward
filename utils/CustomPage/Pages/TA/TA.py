import contextlib
import json
import re
import tempfile
from utils.Config import Config
from utils.CustomPage.CustomObject import CustomObject
import constants as _C

import boto3
from botocore.exceptions import ClientError
from datetime import datetime, timezone
from collections import defaultdict
import os

class TA(CustomObject):
    # SHEETS_TO_SKIP = ['Info', 'Appendix']
    taFindings = {}
    taError = ''
    ResourcesToTrack = {}
    
    # Class-level cache to prevent duplicate execution
    _cache = {}
    _cache_key = None
    
    # File cache format; a file with another version is ignored.
    CACHE_VERSION = '1.1'
    CACHE_TTL_HOURS = 4

    def __init__(self):
        super().__init__()
        # Pillar (e.g. 'SECURITY') -> reason it could not be read in this scan.
        self.failedPillars = {}
        return

    @staticmethod
    def _accountId():
        """Account the current credentials resolve to. The in-memory and file caches are
        keyed on it, so one account's TA data never appears in another account's report."""
        from utils.Config import Config
        return (Config.get('stsInfo') or {}).get('Account') or Config.get('ACCOUNT_ID', 'default')
    
    def build(self):
        # Create a cache key based on current session/account
        from utils.Config import Config
        account_id = TA._accountId()
        regions = Config.get('REGIONS_SELECTED', ['us-east-1'])
        cache_key = f"{account_id}_{'-'.join(regions)}"
        
        # Check if we already have data for this session (in-memory cache)
        if cache_key in TA._cache:
            print("... Using in-memory cached TA data (already collected in this session)")
            cached_data = TA._cache[cache_key]
            self.taFindings = cached_data.get('taFindings', {})
            self.taError = cached_data.get('taError', '')
            self.failedPillars = dict(cached_data.get('failedPillars', {}))
            return
        
        # File cache (persistent across runs); only complete results are cached.
        cache_file_path = self._get_cache_file_path(account_id)
        if self._load_from_cache(cache_file_path, account_id):
            print(f"... Using cached TA data from file (generated {self._cacheAge})")
            # Also populate in-memory cache for this session
            TA._cache[cache_key] = {
                'taFindings': self.taFindings.copy(),
                'taError': self.taError,
                'failedPillars': {},
            }
            return
        
        print("... Running CP - TA, it can takes up to 15 seconds")
        ssBoto = Config.get('ssBoto')
        
        # Handle case where ssBoto is not properly set (e.g., when running standalone)
        if not ssBoto or not hasattr(ssBoto, 'client'):
            try:
                import boto3
                ssBoto = boto3.Session()
                print("Using default boto3 session for TA")
            except Exception as e:
                errMsg = f"Error: TA unable to initialize boto3 session. {str(e)}"
                self.taError = errMsg
                print(errMsg)
                return
        
        # Use newer trustedadvisor service API for fast insights
        try:
            # The Trusted Advisor API is addressed through us-east-1 in the
            # commercial partition and through the partition's own Region in
            # AWS China (trustedadvisor.cn-north-1.amazonaws.com.cn).
            ta_region = 'us-east-1'
            if (Config.get('AWS_PARTITION', 'aws') or 'aws') != 'aws':
                ta_region = Config.get('GLOBAL_REGION', ta_region) or ta_region
            ta_client = ssBoto.client('trustedadvisor', region_name=ta_region)
            print("Collecting from Trusted Advisor API...")
            api_data = self._build_with_trustedadvisor_api(ta_client)
            
            if api_data:
                self.taFindings = api_data
                print(f"TA data collection complete. Found pillars: {list(self.taFindings.keys())}")
                
                # Cache only a complete result, so a failed pillar is retried next run.
                if not self.failedPillars:
                    self._save_to_cache(cache_file_path, account_id, regions)
            else:
                # Keep the specific reason set by _build_with_trustedadvisor_api.
                errMsg = self.taError or "Error: TA unable to generate data from Trusted Advisor API."
                self.taError = errMsg
                print(errMsg)
        except Exception as e:
            errMsg = f"Error: TA unable to generate. {str(e)}"
            self.taError = errMsg
            print(errMsg)
        
        if self.taError and not self.taFindings:
            self._recordCoverageGap()

        # Cache the results in memory for this session
        TA._cache[cache_key] = {
            'taFindings': self.taFindings.copy(),
            'taError': self.taError,
            'failedPillars': dict(self.failedPillars),
        }

    def _build_with_trustedadvisor_api(self, ta_client):
        """Build TA data using the newer trustedadvisor service API"""
        findings = defaultdict(lambda: defaultdict(list))
        api_data = {}
    
        try:
            pillars = ['cost_optimizing', 'security', 'performance', 'fault_tolerance', 'service_limits', 'operational_excellence']

            # First check if user has access to Trusted Advisor
            try:
                # Test API access with a simple call
                ta_client.list_recommendations(pillar='security', maxResults=1)
            except ClientError as e:
                # Some endpoints repeat the code ("AccessDeniedException, AccessDeniedException").
                error_code = str(e.response['Error'].get('Code', '')).split(',')[0].strip()
                if error_code == 'SubscriptionRequiredException':
                    errMsg = "Error: TA unable to generate. Your AWS account doesn't have the required Business or Enterprise Support plan for Trusted Advisor access."
                    self.taError = errMsg
                    print(errMsg)
                    return {}
                elif error_code in ['AccessDeniedException', 'UnauthorizedOperation']:
                    errMsg = "Error: TA unable to generate. " + e.response['Error']['Message'].rstrip('.') + '.'
                    if (Config.get('AWS_PARTITION', 'aws') or 'aws') != 'aws':
                        errMsg += (" In AWS China the Trusted Advisor API answers AccessDenied when the account has no"
                                   " Business or Enterprise Support plan, or when the caller lacks trustedadvisor:* permissions.")
                    self.taError = errMsg
                    print(errMsg)
                    return {}
                else:
                    raise e

    
            for pillar in pillars:
                try:
                    # Get recommendations for each pillar, every page
                    recommendations = []
                    kwargs = {'pillar': pillar}
                    while True:
                        page = ta_client.list_recommendations(**kwargs)
                        recommendations.extend(page.get('recommendationSummaries', []) or [])
                        if not page.get('nextToken'):
                            break
                        kwargs['nextToken'] = page['nextToken']

                    active_recommendations = [
                        recomm for recomm in recommendations 
                        if recomm['status'] not in ['resolved', 'dismissed']
                    ]
                    
                    # Process each recommendation
                    for recomm in active_recommendations:
                        # Get detailed recommendation information
                        detailed_recomm = ta_client.get_recommendation(
                            recommendationIdentifier=recomm['arn']
                        )['recommendation']
                        
                        # Create recommendation data structure
                        recomm_data = {
                            'name': recomm['name'],
                            'description': detailed_recomm.get('description', 'N/A'),
                            'status': recomm['status'],
                            'source': 'trustedadvisor_api',
                            'last_updated': recomm.get('lastUpdatedAt', 'N/A'),
                            'lifecycle_stage': recomm.get('lifecycleStage', 'N/A'),
                            'error_count': recomm.get('resourcesAggregates', {}).get('errorCount', 0),
                            'warning_count': recomm.get('resourcesAggregates', {}).get('warningCount', 0),
                            'ok_count': recomm.get('resourcesAggregates', {}).get('okCount', 0)
                        }
                        
                        # Add cost optimization specific data
                        if pillar == 'cost_optimizing':
                            cost_data = recomm.get('pillarSpecificAggregates', {}).get('costOptimizing', {})
                            recomm_data.update({
                                'estimated_savings': cost_data.get('estimatedMonthlySavings', 0),
                                'estimated_percent_savings': cost_data.get('estimatedPercentMonthlySavings', 0)
                            })
                        
                        # Group by service
                        for service in recomm.get('awsServices', ['UNKNOWN']):
                            findings[pillar][service].append(recomm_data)
                
                except Exception as e:
                    # A pillar that could not be read is not a pillar without findings.
                    print(f"Error processing pillar {pillar} in newer API: {str(e)}")
                    self._recordPillarGap(pillar, str(e))
                    findings.pop(pillar, None)
                    continue
            
            # Convert findings to the expected format. A pillar read without
            # active recommendations is listed with zero totals; a failed one is not.
            for pillar in pillars:
                if pillar.upper() in self.failedPillars:
                    continue
                services = findings.get(pillar, {})
                secTitle = pillar.upper()
                secTotal = {"Error": 0, "Warning": 0, "OK": 0}
                rowInfo = []
                thead = ["Services", "Findings", "# Error", "# Warning", "# OK", "Last Updated"]
                if pillar == 'cost_optimizing':
                    thead.append("Estimated Monthly Savings")
                    thead.append("Estimated Percent Savings")

                for service, recommendations in services.items():
                    total_error = sum(r['error_count'] for r in recommendations)
                    total_warning = sum(r['warning_count'] for r in recommendations)
                    total_ok = sum(r['ok_count'] for r in recommendations)
                    
                    secTotal['Error'] += total_error    
                    secTotal['Warning'] += total_warning
                    secTotal['OK'] += total_ok
                    
                    # Process individual recommendations
                    for recomm in recommendations:
                        detail = [service]

                        statClass = 'success'
                        if recomm['status'] == 'error':
                            statClass = 'danger'
                        elif recomm['status'] == 'warning':
                            statClass = 'warning'
                            
                        statusStr = "<span class='badge badge-{}'>{}</span>".format(statClass, recomm['status'].upper())

                        detail.append(f"{statusStr} {recomm['name']} <i>(Source: {recomm['source']})</i>")
                        detail.append(f"{recomm['error_count']}")
                        detail.append(f"{recomm['warning_count']}")
                        detail.append(f"{recomm['ok_count']}")

                        # Convert datetime to string to avoid JSON serialization issues
                        try:
                            parsed_datetime = datetime.fromisoformat(f"{recomm['last_updated']}")
                            formatted_datetime = parsed_datetime.strftime('%Y-%m-%d %H:%M:%S')
                            detail.append(f"{formatted_datetime} UTC")
                        except (ValueError, TypeError):
                            # Fallback if datetime parsing fails
                            detail.append(f"{recomm['last_updated']}")
                        
                        if pillar == 'cost_optimizing':
                            detail.append(f"${recomm['estimated_savings']:,.2f}")
                            detail.append(f"{recomm['estimated_percent_savings']:.1f}%")

                        detail.append(f"{recomm['description']}")
                        rowInfo.append(detail)

                api_data[secTitle] = [rowInfo, thead, secTotal.copy()]
                
            return api_data

        except Exception as e:
            print(f"Error in newer Trusted Advisor API: {str(e)}")
            self.taError = "Error: TA unable to generate. {}".format(str(e)[:300])
            return {}

    def _recordPillarGap(self, pillar, reason):
        reason = (reason or 'unknown error').strip()[:300]
        self.failedPillars[pillar.upper()] = reason
        try:
            from utils import ServiceAvailability
            ServiceAvailability.record_gap(
                'Trusted Advisor {} recommendations'.format(pillar), reason,
                region=Config.get('GLOBAL_REGION', ''), service='trustedadvisor',
            )
        except Exception as error:  # nosec B110 - reporting must not break the scan
            print('Could not record Trusted Advisor coverage gap: {}'.format(error))

    def _recordCoverageGap(self):
        """Report an empty Trusted Advisor page as reduced coverage, not as no findings."""
        try:
            from utils import ServiceAvailability
            reason = re.sub(r'^Error:\s*', '', self.taError or 'no Trusted Advisor data').strip()
            ServiceAvailability.record_gap(
                'Trusted Advisor page (all pillars)', reason[:300],
                region=Config.get('GLOBAL_REGION', ''), service='trustedadvisor',
            )
        except Exception as error:  # nosec B110 - reporting must not break the scan
            print('Could not record Trusted Advisor coverage gap: {}'.format(error))

    def _map_check_to_service(self, check_name):
        """Map Trusted Advisor check names to AWS service names"""
        check_name_lower = check_name.lower()
        
        # Service mapping based on check names
        service_mappings = {
            'redshift': 'Amazon Redshift',
            'rds': 'Amazon RDS',
            'ec2': 'Amazon EC2',
            'ebs': 'Amazon EBS',
            's3': 'Amazon S3',
            'cloudfront': 'Amazon CloudFront',
            'elb': 'Elastic Load Balancing',
            'lambda': 'AWS Lambda',
            'dynamodb': 'Amazon DynamoDB',
            'elasticache': 'Amazon ElastiCache',
            'route 53': 'Amazon Route 53',
            'iam': 'AWS IAM',
            'vpc': 'Amazon VPC',
            'cloudwatch': 'Amazon CloudWatch',
            'auto scaling': 'Amazon EC2 Auto Scaling',
            'elastic beanstalk': 'AWS Elastic Beanstalk',
            'cloudformation': 'AWS CloudFormation',
            'kinesis': 'Amazon Kinesis',
            'sqs': 'Amazon SQS',
            'sns': 'Amazon SNS'
        }
        
        # Find matching service
        for keyword, service in service_mappings.items():
            if keyword in check_name_lower:
                return service
        
        # Default to generic service name if no match found
        return 'AWS Service'
    
    @classmethod
    def clear_cache(cls):
        """Clear the TA data cache - useful for testing or forcing refresh"""
        cls._cache.clear()
        print("TA in-memory cache cleared")
    
    @classmethod
    def clear_file_cache(cls, account_id=None):
        """
        Clear the TA file cache.
        If account_id is provided, clear only that account's cache.
        Otherwise, clear all TA cache files.
        """
        import shutil
        
        if account_id:
            cache_file = cls._get_cache_file_path_static(account_id)
            if os.path.exists(cache_file):
                os.remove(cache_file)
                print(f"TA file cache cleared for account {account_id}")
            else:
                print(f"No cache file found for account {account_id}")
        else:
            if os.path.exists(_C.TA_CACHE_DIR):
                shutil.rmtree(_C.TA_CACHE_DIR)
                print("All TA file caches cleared")
            else:
                print("No TA cache directory found")
    
    def _get_cache_file_path(self, account_id):
        """Get the cache file path for the given account ID"""
        return self._get_cache_file_path_static(account_id)
    
    @staticmethod
    def _get_cache_file_path_static(account_id):
        """Static method to get cache file path"""
        cache_dir = os.path.join(_C.TA_CACHE_DIR, account_id)
        return os.path.join(cache_dir, '__ta.json')
    
    @staticmethod
    def _trusted(path):
        """Owned by this user, a regular file, and not writable by group or others."""
        try:
            info = os.lstat(path)
        except OSError:
            return False
        if not os.path.isfile(path) or os.path.islink(path):
            return False
        if hasattr(os, 'getuid') and info.st_uid != os.getuid():
            return False
        return not info.st_mode & 0o022

    @staticmethod
    def _validFindings(findings):
        if not isinstance(findings, dict):
            return False
        for value in findings.values():
            if not (isinstance(value, list) and len(value) == 3 and isinstance(value[0], list)
                    and isinstance(value[1], list) and isinstance(value[2], dict)):
                return False
        return True

    def _load_from_cache(self, cache_file_path, account_id, ttl_hours=CACHE_TTL_HOURS):
        """
        Load TA data from the file cache, which replaces an API answer. A file this
        user did not write, that others can modify, that belongs to another
        account, has another format, or whose recorded generation time is outside
        the TTL is ignored. The age comes from the payload, not the file mtime, so
        touching the file cannot extend it.
        """
        if not self._trusted(cache_file_path):
            return False
        try:
            with open(cache_file_path, 'r', encoding='utf-8') as f:
                cache_data = json.load(f)
        except (OSError, ValueError, UnicodeError) as e:
            print(f"Error loading from cache: {e}")
            return False
        if not isinstance(cache_data, dict) or cache_data.get('version') != self.CACHE_VERSION:
            return False
        if str(cache_data.get('account_id')) != str(account_id):
            return False
        try:
            generated = datetime.fromisoformat(cache_data['timestamp'])
            age = (datetime.now(timezone.utc) - generated).total_seconds()
        except (KeyError, TypeError, ValueError):
            return False
        if age < 0 or age > ttl_hours * 3600:
            return False
        findings = cache_data.get('taFindings')
        if not self._validFindings(findings):
            return False
        self.taFindings = findings
        self.taError = str(cache_data.get('taError') or '')
        self.failedPillars = {}
        self._cacheAge = f"{int(age / 60)} minutes ago"
        return True

    def _save_to_cache(self, cache_file_path, account_id, regions):
        """Save TA data to cache file"""
        try:
            cache_dir = os.path.dirname(cache_file_path)
            os.makedirs(cache_dir, mode=0o700, exist_ok=True)
            os.chmod(cache_dir, 0o700)
            cache_data = {
                'version': self.CACHE_VERSION,
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'account_id': str(account_id),
                'regions': regions,
                'ttl_hours': self.CACHE_TTL_HOURS,
                'taFindings': self.taFindings,
                'taError': self.taError
            }
            # Write a private temporary file and rename it over the cache, so a
            # planted symlink at the cache path is replaced rather than followed.
            descriptor, temporary = tempfile.mkstemp(prefix='.__ta.', dir=cache_dir)
            try:
                with os.fdopen(descriptor, 'w', encoding='utf-8') as f:
                    json.dump(cache_data, f, indent=2)
                os.replace(temporary, cache_file_path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(temporary)
                raise
            print(f"TA data cached to: {cache_file_path}")
        except Exception as e:
            print(f"Warning: Failed to save TA cache: {e}")
            # Don't fail the entire operation if caching fails

    def printInfo(self, service):
        """
        Return TA data in JSON format for CustomPage system.
        This method is called by CustomPage.writeOutput() to save TA data.
        
        NOTE: TA data is account-wide, not service-specific, so we don't build here.
        Build happens later in buildPage() after all services are scanned.
        """
        # Check cache first to avoid duplicate builds
        from utils.Config import Config
        account_id = TA._accountId()
        regions = Config.get('REGIONS_SELECTED', ['us-east-1'])
        cache_key = f"{account_id}_{'-'.join(regions)}"
        
        # If cache exists, load from cache
        if cache_key in TA._cache and not self.taFindings:
            cached_data = TA._cache[cache_key]
            self.taFindings = cached_data.get('taFindings', {})
            self.taError = cached_data.get('taError', '')
            self.failedPillars = dict(cached_data.get('failedPillars', {}))
        
        # Return None to skip per-service file generation
        # TA data will be generated once during buildPage()
        if not self.taFindings and not self.taError:
            return None
        
        if self.taError:
            # Return error data structure for Cloudscape UI
            error_data = {
                'error': self.taError,
                'pillars': {}
            }
            return json.dumps(error_data)
        
        if not self.taFindings:
            # Return empty data structure for Cloudscape UI
            empty_data = {
                'error': 'No Trusted Advisor data available',
                'pillars': {}
            }
            return json.dumps(empty_data)
        
        # Convert taFindings to format expected by Cloudscape UI
        pillars = {}
        
        # Define all 6 AWS Well-Architected pillars to ensure they all appear
        all_pillars = {
            'COST_OPTIMIZING': 'Cost Optimization',
            'SECURITY': 'Security', 
            'PERFORMANCE': 'Performance',
            'FAULT_TOLERANCE': 'Reliability',
            'SERVICE_LIMITS': 'Service Quotas',
            'OPERATIONAL_EXCELLENCE': 'Operational Excellence'
        }
        
        # Initialize all pillars with empty data
        for pillar_name, pillar_display_name in all_pillars.items():
            pillars[pillar_name] = {
                'headers': ["Services", "Findings", "# Error", "# Warning", "# OK", "Last Updated"],
                'rows': [],
                'totals': {"Error": 0, "Warning": 0, "OK": 0}
            }
            
            # Add cost-specific headers for cost optimization pillar
            if pillar_name == 'COST_OPTIMIZING':
                pillars[pillar_name]['headers'].extend(["Estimated Monthly Savings", "Estimated Percent Savings"])
        
        # Override with actual data where available
        for pillar_name, pillar_data in self.taFindings.items():
            if len(pillar_data) == 3:  # [rowInfo, thead, secTotal]
                rowInfo, thead, secTotal = pillar_data
                pillars[pillar_name] = {
                    'headers': thead,
                    'rows': rowInfo,
                    'totals': secTotal
                }
        
        # A pillar that could not be read is marked, never shown as zero findings.
        for pillar_name, reason in (getattr(self, 'failedPillars', {}) or {}).items():
            pillars.setdefault(pillar_name, {'headers': [], 'rows': [], 'totals': {}})
            pillars[pillar_name]['error'] = 'Not evaluated: ' + reason

        # Return data structure compatible with Cloudscape UI
        ta_data = {
            'error': '',
            'pillars': pillars
        }
        
        return json.dumps(ta_data)