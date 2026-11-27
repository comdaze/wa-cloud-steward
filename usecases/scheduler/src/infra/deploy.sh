#!/bin/bash
set -e

# Function to validate AWS services
validate_services() {
    # Return true if SERVICES is an empty string
    if [ -z "$SERVICES" ]; then
        echo "No services specified. Proceeding with empty service list."
        return 0
    fi

    local valid_services=$(aws service-quotas list-services --query 'Services[].ServiceCode')
    local invalid_services=()

    IFS=',' read -ra service_array <<< "$SERVICES"
    for service in "${service_array[@]}"; do
        service=$(echo $service | xargs)
        if ! echo "$valid_services" | grep -qw "$service"; then
            invalid_services+=("$service")
        fi
    done

    if [ ${#invalid_services[@]} -eq 0 ]; then
        echo "All specified services are valid."
        return 0
    else
        echo "The following services are invalid: ${invalid_services[*]}"
        return 1
    fi
}

# Function to validate AWS regions
validate_regions() {

    # Return true if REGIONS is "ALL"
    if [ "$REGIONS" = "ALL" ] || [ -z "$REGIONS" ]; then
        echo "All regions selected."
        return 0
    fi

    local valid_regions=$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)
    local invalid_regions=()

    IFS=',' read -ra regions <<< "$REGIONS"
    for region in "${regions[@]}"; do
        region=$(echo $region | xargs)
        if [[ ! $valid_regions =~ (^|[[:space:]])$region($|[[:space:]]) ]]; then
            invalid_regions+=($region)
        fi
    done

    if [ ${#invalid_regions[@]} -eq 0 ]; then
        echo "Regions are valid."
        return 0
    else
        echo "The following regions are invalid: ${invalid_regions[*]}"
        return 1
    fi
}

# Function to validate cron expression
validate_cron() {
    # Same rule as the config Lambda: one fixed minute, at most four fixed hours, or whole days.
    local cron_regex='^cron\([0-5]?[0-9] ([01]?[0-9]|2[0-3])(,([01]?[0-9]|2[0-3])){0,3}( [0-9A-Za-z*?/,#-]+){4}\)$'
    local rate_regex='^rate\([1-9][0-9]{0,2} days?\)$'
    
    if [[ ! $FREQUENCY =~ $cron_regex && ! $FREQUENCY =~ $rate_regex ]]; then
        echo "Invalid cron expression format: $FREQUENCY"
        return 1
    else
        echo "Cron expressiom is valid"
        return 0
    fi
}

# Validate environment variables
if [ -z "${SERVICES+x}" ] || [ -z "${REGIONS+x}" ] || [ -z "${FREQUENCY+x}" ]; then
    echo "Error: SERVICES, REGIONS, and FREQUENCY environment variables must be set (can be empty, but must be set)."
    exit 1
fi

# Validate services
if ! validate_services "$SERVICES"; then
    echo "Please enter valid service(s) or leave empty"
    exit 1
fi

# Validate regions
if ! validate_regions "$REGIONS"; then
    echo "Please enter valid region(s)"
    exit 1
fi

# Validate cron expression
if ! validate_cron "$FREQUENCY"; then
    echo "Please enter a valid cron expression"
    exit 1
fi

# Get the DynamoDB table name from the stack outputs
TABLE_NAME=$(aws cloudformation describe-stacks --stack-name ServiceScreenerAutomationStack --query "Stacks[0].Outputs[?OutputKey=='DynamoDBTableName'].OutputValue" --output text)

if [ -z "$TABLE_NAME" ]; then
    echo "Failed to retrieve DynamoDB table name from stack outputs"
    exit 1
fi

echo "DynamoDB table name: $TABLE_NAME"

# Insert initial item into DynamoDB
echo "Inserting initial item into DynamoDB..."
# Build the item in a private file: values are JSON-encoded (no quoting breakage), and the
# crossAccounts ExternalIds never appear on the command line or in shell history.
ITEM_FILE="$(mktemp)"
chmod 600 "$ITEM_FILE"
trap 'rm -f "$ITEM_FILE"' EXIT
python3 - "$ITEM_FILE" <<'PY'
import json, os, sys

def string_set(name):
    values = {v.strip() for v in os.environ.get(name, '').split(',')}
    return {'SS': sorted(values)}

cross_accounts = os.environ.get('CROSSACCOUNTS', '')
if cross_accounts.strip():
    doc = json.loads(cross_accounts)
    entries = [doc.get('general') or {}] + list((doc.get('accountLists') or {}).values())
    if any('ExternalId' in (entry or {}) for entry in entries):
        sys.exit('CROSSACCOUNTS must not contain a plain ExternalId: store it in Secrets Manager '
                 'and reference it with ExternalIdSecret (see usecases/scheduler/README.md).')
item = {
    'name': {'S': os.environ['NAME']},
    'services': string_set('SERVICES'),
    'regions': string_set('REGIONS'),
    'emails': string_set('EMAIL_LIST'),
    'frequency': {'S': os.environ['FREQUENCY']},
    'crossAccounts': {'S': os.environ.get('CROSSACCOUNTS', '')},
}
with open(sys.argv[1], 'w', encoding='utf-8') as f:
    json.dump(item, f)
PY
aws dynamodb put-item \
    --table-name "$TABLE_NAME" \
    --item "file://$ITEM_FILE"

echo "Initial item inserted successfully"
