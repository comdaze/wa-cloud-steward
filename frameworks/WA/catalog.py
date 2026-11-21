import argparse
import hashlib
import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone


TOC_URL = 'https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json'
BASE_URL = 'https://docs.aws.amazon.com/wellarchitected/latest/framework/'
BP_PATTERN = re.compile(r'^([A-Z]{2,5}\d{2}-BP\d{2})\b\s*(.*)$')


def _slug(value):
    return re.sub(r'[^a-z0-9]+', '-', value.lower()).strip('-')


def _walk(nodes, ancestors=None):
    ancestors = ancestors or []
    for node in nodes:
        match = BP_PATTERN.match(node.get('title', ''))
        if match:
            yield {
                'bp_id': match.group(1),
                'bp_title': match.group(2),
                'href': node.get('href'),
                'ancestors': ancestors,
            }
        yield from _walk(node.get('contents', []), ancestors + [node])


def _source_base_url(source_url):
    return source_url.rsplit('/', 1)[0] + '/'


def build_catalog(toc, retrieved_at=None, source_sha256=None, source_url=TOC_URL):
    retrieved_at = retrieved_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    source_base_url = _source_base_url(source_url)
    raw_records = list(_walk(toc.get('contents', [])))
    if not raw_records:
        raise ValueError('No Well-Architected best practices found in the TOC')

    duplicate_ids = sorted(
        bp_id for bp_id, count in Counter(record['bp_id'] for record in raw_records).items()
        if count > 1
    )
    best_practices = []
    questions = {}
    areas = {}
    seen = set()
    unknown_groups = set()
    for record in raw_records:
        bp_id = record['bp_id']
        if bp_id in seen:
            continue
        seen.add(bp_id)

        prefix = re.match(r'^[A-Z]{2,5}', bp_id).group(0)
        question_id = bp_id.split('-BP', 1)[0]
        ancestors = record['ancestors']
        if len(ancestors) < 2:
            raise ValueError('Best practice {} has no question parent'.format(bp_id))
        top_node = ancestors[0]
        question_node = ancestors[-1]
        area_node = top_node if len(ancestors) == 2 else ancestors[1]
        group_name = top_node['title']
        if group_name == 'Cloud Foundations':
            area_type = 'foundation'
        elif group_name == 'Cloud Workloads':
            area_type = 'pillar'
        else:
            area_type = 'unknown'
            unknown_groups.add(group_name)

        group_id = _slug(top_node.get('href', top_node['title']).rsplit('.', 1)[0])
        area_id = prefix.lower()
        question_url = urllib.parse.urljoin(source_base_url, question_node.get('href', ''))
        bp_url = urllib.parse.urljoin(source_base_url, record.get('href') or '')
        if not question_url.startswith(source_base_url) or not bp_url.startswith(source_base_url):
            raise ValueError('Documentation URL escaped the Well-Architected documentation base')

        areas[area_id] = {
            'area_id': area_id,
            'area_prefix': prefix,
            'area_name': area_node['title'],
            'area_type': area_type,
            'group_id': group_id,
            'group_name': group_name,
            'area_url': urllib.parse.urljoin(source_base_url, area_node.get('href', '')),
        }
        questions[question_id] = {
            'question_id': question_id,
            'question_title': question_node['title'],
            'question_url': question_url,
            'area_id': area_id,
        }
        best_practices.append({
            'bp_id': bp_id,
            'bp_title': record['bp_title'],
            'bp_url': bp_url,
            'question_id': question_id,
            'area_id': area_id,
        })

    best_practices.sort(key=lambda item: item['bp_id'])
    question_list = sorted(questions.values(), key=lambda item: item['question_id'])
    area_list = sorted(areas.values(), key=lambda item: item['area_prefix'])
    pillar_list = [area for area in area_list if area['area_type'] == 'pillar']
    foundation_list = [area for area in area_list if area['area_type'] == 'foundation']
    bp_ids = {item['bp_id'] for item in best_practices}
    question_ids = {item['question_id'] for item in question_list}
    per_area = {
        area['area_id']: {
            'type': area['area_type'],
            'questions': sum(q['area_id'] == area['area_id'] for q in question_list),
            'best_practices': sum(bp['area_id'] == area['area_id'] for bp in best_practices),
        }
        for area in area_list
    }

    errors = []
    if duplicate_ids:
        errors.append('Duplicate best-practice IDs: {}'.format(', '.join(duplicate_ids)))
    if any(BP_PATTERN.match(bp_id) is None for bp_id in bp_ids):
        errors.append('Invalid best-practice ID')
    if any(bp['question_id'] not in question_ids for bp in best_practices):
        errors.append('Best practice references an unknown question')
    if any(counts['questions'] == 0 or counts['best_practices'] == 0 for counts in per_area.values()):
        errors.append('A discovered framework area has no questions or best practices')
    if len(best_practices) < 20:
        errors.append('Best-practice count is below the sanity floor')
    if len(area_list) > 1 and max(v['best_practices'] for v in per_area.values()) >= len(best_practices) * 0.9:
        errors.append('Best-practice distribution across framework areas is implausible')
    if unknown_groups:
        errors.append('Unknown top-level framework groups: {}'.format(', '.join(sorted(unknown_groups))))
    if len(pillar_list) != 6:
        errors.append('Expected six Well-Architected pillars, found {}'.format(len(pillar_list)))
    if len(foundation_list) != 1:
        errors.append('Expected one Cloud Foundations area, found {}'.format(len(foundation_list)))

    pillar_ids = {area['area_id'] for area in pillar_list}
    foundation_ids = {area['area_id'] for area in foundation_list}
    return {
        'schema_version': 'service-screener.wa-catalog.v2',
        'source': {
            'url': source_url,
            'base_url': source_base_url,
            'retrieved_at': retrieved_at,
            'sha256': source_sha256,
        },
        'valid': not errors,
        'validation_errors': errors,
        'counts': {
            'pillars': len(pillar_list),
            'foundation_areas': len(foundation_list),
            'questions': len(question_list),
            'best_practices': len(best_practices),
            'framework_questions': sum(q['area_id'] in pillar_ids for q in question_list),
            'framework_best_practices': sum(bp['area_id'] in pillar_ids for bp in best_practices),
            'foundation_questions': sum(q['area_id'] in foundation_ids for q in question_list),
            'foundation_best_practices': sum(bp['area_id'] in foundation_ids for bp in best_practices),
            'per_area': per_area,
        },
        'areas': area_list,
        'pillars': pillar_list,
        'foundations': foundation_list,
        'questions': question_list,
        'best_practices': best_practices,
    }


def fetch_catalog(url=TOC_URL, timeout=30):
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme != 'https'
        or parsed.hostname != 'docs.aws.amazon.com'
        or not parsed.path.startswith('/wellarchitected/')
        or not parsed.path.endswith('/framework/toc-contents.json')
    ):
        raise ValueError('Well-Architected documentation must use the canonical HTTPS AWS documentation host and framework TOC path')
    request = urllib.request.Request(url, headers={'User-Agent': 'service-screener-wa-catalog/1.0'})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read()
    toc = json.loads(payload.decode('utf-8'))
    digest = hashlib.sha256(payload).hexdigest()
    return build_catalog(toc, source_sha256=digest, source_url=url)


def build_framework_map(catalog, check_mappings):
    if not catalog.get('valid'):
        raise ValueError('Cannot build a framework map from an invalid catalog')

    live_ids = {bp['bp_id'] for bp in catalog['best_practices']}
    stale_ids = sorted(set(check_mappings) - live_ids)
    if stale_ids:
        raise ValueError('Scanner mappings reference retired WA IDs: {}'.format(', '.join(stale_ids)))

    areas = {area['area_id']: area for area in catalog['areas']}
    mapping = {}
    for bp in catalog['best_practices']:
        area_name = areas[bp['area_id']]['area_name']
        mapping.setdefault(area_name, {})[bp['bp_id']] = check_mappings.get(bp['bp_id'], [])

    source_base_url = catalog['source']['base_url']
    return {
        'metadata': {
            'originator': 'AWS',
            'shortname': 'WA',
            'fullname': 'AWS Well-Architected Framework',
            'description': 'Generated from the live AWS Well-Architected Framework documentation. Cloud Foundations is shown separately from the six pillars. Best practices without an automated Service Screener mapping are marked Not available.',
            '_': source_base_url + 'framework.html',
            'emptyCheckDefaultMsg': 'No automated Service Screener check is mapped to this best practice.'
        },
        'catalog': {
            'schema_version': catalog['schema_version'],
            'source': catalog['source'],
            'counts': catalog['counts'],
        },
        'mapping': mapping,
    }


def _atomic_json_write(path, data):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, temporary_path = tempfile.mkstemp(prefix='.wa-', suffix='.json', dir=directory)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            json.dump(data, output, ensure_ascii=False, indent=2)
            output.write('\n')
        os.replace(temporary_path, path)
    except Exception:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise


def sync(output_path, map_path, mappings_path, url=TOC_URL):
    with open(mappings_path, encoding='utf-8') as source:
        check_mappings = json.load(source)
    catalog = fetch_catalog(url=url)
    framework_map = build_framework_map(catalog, check_mappings)
    _atomic_json_write(output_path, catalog)
    _atomic_json_write(map_path, framework_map)
    return catalog


def main():
    module_dir = os.path.dirname(__file__)
    parser = argparse.ArgumentParser(description='Synchronize the AWS Well-Architected documentation catalog')
    parser.add_argument('--url', default=TOC_URL)
    parser.add_argument('--output', default=os.path.join(module_dir, 'catalog.json'))
    parser.add_argument('--map-output', default=os.path.join(module_dir, 'map.json'))
    parser.add_argument('--mappings', default=os.path.join(module_dir, 'check-mappings.json'))
    args = parser.parse_args()

    catalog = sync(args.output, args.map_output, args.mappings, args.url)
    print(
        'WA catalog synchronized: {} pillars, {} foundation area, {} questions, {} best practices'.format(
            catalog['counts']['pillars'],
            catalog['counts']['foundation_areas'],
            catalog['counts']['questions'],
            catalog['counts']['best_practices'],
        )
    )


if __name__ == '__main__':
    main()
