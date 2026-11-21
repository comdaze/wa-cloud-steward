import sys

import botocore
from botocore.config import Config as bConfig

from utils.AwsPartition import get_global_region
from utils.Config import Config
from utils.Tools import _warn, _info


class AwsRegionSelector:

    @staticmethod
    def get_all_enabled_regions(minimal=False):
        ssBoto = Config.get('ssBoto', None)
        if ssBoto is None:
            raise RuntimeError('BOTO3 SESSION IS MISSING IN REGION SELECTOR')

        if not minimal and AwsRegionSelector.prompt_confirm_get_all_regions() is False:
            sys.exit('__SCRIPT HALT__, user decided not to proceed')

        region = get_global_region(ssBoto.region_name)
        conf = bConfig(region_name=region)
        regions = []

        try:
            acct = ssBoto.client('account', config=conf)
            paginator = acct.get_paginator('list_regions')
            for page in paginator.paginate(
                RegionOptStatusContains=['ENABLED', 'ENABLED_BY_DEFAULT'],
                PaginationConfig={'PageSize': 20},
            ):
                regions.extend(info['RegionName'] for info in page.get('Regions', []))
        except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError) as error:
            _warn('Account region discovery unavailable; falling back to EC2: {}'.format(error))
            ec2 = ssBoto.client('ec2', config=conf)
            results = ec2.describe_regions(AllRegions=False)
            regions = [info['RegionName'] for info in results.get('Regions', [])]

        regions = sorted(set(regions))
        _info('The following region(s) are enabled/opt-in')
        _info('[' + str(len(regions)) + '] | ' + ', '.join(regions))
        return regions

    @staticmethod
    def prompt_confirm_get_all_regions():
        print()
        _warn('You specify --regions as ALL. It will loop through all ENABLED/OPT-IN regions and it is going to take sometime to complete.')

        attempt = 0
        while True:
            if attempt > 0:
                _warn('You have entered an invalid option. Please try again.')

            confirm = input("Do you want to process? Please enter 'y' for yes, 'n' for no: ").lower()
            attempt += 1
            if confirm in ['y', 'n']:
                break

        return confirm == 'y'

    @staticmethod
    def prompt_for_region(skip_confirmation=False):
        regions = AwsRegionSelector.get_all_enabled_regions(minimal=True)

        print('--------------------------------------')
        print('Available regions:')
        for region in regions:
            print(region)
        print('--------------------------------------')

        selected_regions = input('Select regions to scan (comma separated): ')
        if not selected_regions:
            return False

        selected_regions = [
            region.strip().lower()
            for region in selected_regions.split(',')
            if region.strip().lower() in regions
        ]
        return ','.join(selected_regions)
