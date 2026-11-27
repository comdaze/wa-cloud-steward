import botocore
from utils.Config import Config
from services.Evaluator import Evaluator

# Every setting must be on for account-level Block Public Access to count as on.
PUBLIC_ACCESS_BLOCK_SETTINGS = (
    'BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'
)


class S3Control(Evaluator):
    def __init__(self, s3Control):
        super().__init__()
        self.s3Control = s3Control
        self._resourceName = 'S3AccountLevel'
        self.init()

    # An unexpected error (AccessDenied, throttling, no account id) is raised so
    # that Evaluator records a coverage gap instead of a pass or a false "Off".
    def _checkAccountPublicAccessBlock(self):
        stsInfo = Config.get('stsInfo')
        if not stsInfo or not stsInfo.get('Account'):
            raise RuntimeError('account id unavailable; account-level Block Public Access not read')
        try:
            resp = self.s3Control.get_public_access_block(AccountId=stsInfo['Account'])
        except botocore.exceptions.ClientError as e:
            if e.response.get('Error', {}).get('Code') == 'NoSuchPublicAccessBlockConfiguration':
                self.results['S3AccountPublicAccessBlock'] = [-1, 'Off']
                return
            raise
        settings = resp.get('PublicAccessBlockConfiguration') or {}
        off = [name for name in PUBLIC_ACCESS_BLOCK_SETTINGS if settings.get(name) is not True]
        if not off:
            self.results['S3AccountPublicAccessBlock'] = [1, 'On']
        elif len(off) == len(PUBLIC_ACCESS_BLOCK_SETTINGS):
            self.results['S3AccountPublicAccessBlock'] = [-1, 'Off']
        else:
            self.results['S3AccountPublicAccessBlock'] = [-1, 'Off: ' + ', '.join(off)]

    def _checkStorageLens(self):
        """
        Check if S3 Storage Lens is enabled for the account.
        Storage Lens provides organization-wide visibility into storage usage,
        cost optimization opportunities, and security posture.
        """
        stsInfo = Config.get('stsInfo')
        if not stsInfo or not stsInfo.get('Account'):
            raise RuntimeError('account id unavailable; Storage Lens configurations not read')
        enabled = 0
        kwargs = {'AccountId': stsInfo['Account']}
        try:
            while True:
                resp = self.s3Control.list_storage_lens_configurations(**kwargs)
                for config in resp.get('StorageLensConfigurationList', []) or []:
                    if config.get('IsEnabled', False):
                        enabled += 1
                token = resp.get('NextToken')
                if not token:
                    break
                kwargs['NextToken'] = token
        except botocore.exceptions.ClientError as e:
            if e.response.get('Error', {}).get('Code') != 'NoSuchConfiguration':
                raise
        if enabled:
            self.results['StorageLens'] = [1, f'{enabled} configuration(s) enabled']
        else:
            self.results['StorageLens'] = [-1, 'Not enabled']
