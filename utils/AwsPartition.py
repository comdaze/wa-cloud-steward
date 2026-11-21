from botocore.session import Session as BotocoreSession


GLOBAL_REGIONS = {
    'aws': 'us-east-1',
    'aws-cn': 'cn-north-1',
    'aws-us-gov': 'us-gov-west-1',
    'aws-iso': 'us-iso-east-1',
    'aws-iso-b': 'us-isob-east-1',
    'aws-iso-e': 'eu-isoe-west-1',
    'aws-iso-f': 'us-isof-south-1',
}


def get_partition(region):
    if not region:
        return 'aws'

    try:
        return BotocoreSession().get_partition_for_region(region)
    except ValueError:
        return 'aws'


def get_global_region(region):
    partition = get_partition(region)
    return GLOBAL_REGIONS.get(partition, region or GLOBAL_REGIONS['aws'])


def resolve_session_region(regions=None, configured_region=None):
    if isinstance(regions, str):
        selected = [region.strip() for region in regions.split(',') if region.strip()]
    else:
        selected = list(regions or [])

    if selected and selected[0].upper() != 'ALL':
        return get_global_region(selected[0])
    if configured_region:
        return get_global_region(configured_region)
    return GLOBAL_REGIONS['aws']
