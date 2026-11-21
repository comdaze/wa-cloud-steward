import argparse
import hashlib
import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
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


def build_catalog(toc, retrieved_at=None, source_sha256=None):
    retrieved_at = retrieved_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    raw_records = list(_walk(toc.get('contents', [])))
    if not raw_records:
        raise ValueError('No Well-Architected best practices found in the TOC')

    best_practices = []
    questions = {}
    pillars = {}
    seen = set()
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
        pillar_node = top_node if len(ancestors) == 2 else ancestors[1]

        group_id = _slug(top_node.get('href', top_node['title']).rsplit('.', 1)[0])
        pillar_id = prefix.lower()
        question_url = urllib.parse.urljoin(BASE_URL, question_node.get('href', ''))
        bp_url = urllib.parse.urljoin(BASE_URL, record.get('href') or '')
        if not question_url.startswith(BASE_URL) or not bp_url.startswith(BASE_URL):
            raise ValueError('Documentation URL escaped the Well-Architected documentation base')

        pillars[pillar_id] = {
            'pillar_id': pillar_id,
            'pillar_prefix': prefix,
            'pillar_name': pillar_node['title'],
            'group_id': group_id,
            'group_name': top_node['title'],
            'pillar_url': urllib.parse.urljoin(BASE_URL, pillar_node.get('href', '')),
        }
        questions[question_id] = {
            'question_id': question_id,
            'question_title': question_node['title'],
            'question_url': question_url,
            'pillar_id': pillar_id,
        }
        best_practices.append({
            'bp_id': bp_id,
            'bp_title': record['bp_title'],
            'bp_url': bp_url,
            'question_id': question_id,
            'pillar_id': pillar_id,
        })

    best_practices.sort(key=lambda item: item['bp_id'])
    question_list = sorted(questions.values(), key=lambda item: item['question_id'])
    pillar_list = sorted(pillars.values(), key=lambda item: item['pillar_prefix'])
    bp_ids = {item['bp_id'] for item in best_practices}
    question_ids = {item['question_id'] for item in question_list}
    per_pillar = {
        pillar['pillar_id']: {
            'questions': sum(q['pillar_id'] == pillar['pillar_id'] for q in question_list),
            'best_practices': sum(bp['pillar_id'] == pillar['pillar_id'] for bp in best_practices),
        }
        for pillar in pillar_list
    }

    errors = []
    if len(bp_ids) != len(best_practices):
        errors.append('Duplicate best-practice IDs')
    if any(BP_PATTERN.match(bp_id) is None for bp_id in bp_ids):
        errors.append('Invalid best-practice ID')
    if any(bp['question_id'] not in question_ids for bp in best_practices):
        errors.append('Best practice references an unknown question')
    if any(counts['questions'] == 0 or counts['best_practices'] == 0 for counts in per_pillar.values()):
        errors.append('A discovered pillar has no questions or best practices')
    if len(best_practices) < 20:
        errors.append('Best-practice count is below the sanity floor')
    if len(pillar_list) > 1 and max(v['best_practices'] for v in per_pillar.values()) >= len(best_practices) * 0.9:
        errors.append('Best-practice distribution across pillars is implausible')

    return {
        'schema_version': 'service-screener.wa-catalog.v1',
        'source': {
            'url': TOC_URL,
            'retrieved_at': retrieved_at,
            'sha256': source_sha256,
        },
        'valid': not errors,
        'validation_errors': errors,
        'counts': {
            'pillars': len(pillar_list),
            'questions': len(question_list),
            'best_practices': len(best_practices),
            'per_pillar': per_pillar,
        },
        'pillars': pillar_list,
        'questions': question_list,
        'best_practices': best_practices,
    }


def fetch_catalog(url=TOC_URL, timeout=30):
    if urllib.parse.urlparse(url).scheme != 'https':
        raise ValueError('Well-Architected documentation must be fetched over HTTPS')
    request = urllib.request.Request(url, headers={'User-Agent': 'service-screener-wa-catalog/1.0'})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read()
    toc = json.loads(payload.decode('utf-8'))
    digest = hashlib.sha256(payload).hexdigest()
    return build_catalog(toc, source_sha256=digest)


def build_framework_map(catalog, check_mappings):
    if not catalog.get('valid'):
        raise ValueError('Cannot build a framework map from an invalid catalog')

    live_ids = {bp['bp_id'] for bp in catalog['best_practices']}
    stale_ids = sorted(set(check_mappings) - live_ids)
    if stale_ids:
        raise ValueError('Scanner mappings reference retired WA IDs: {}'.format(', '.join(stale_ids)))

    pillars = {pillar['pillar_id']: pillar for pillar in catalog['pillars']}
    mapping = {}
    for bp in catalog['best_practices']:
        pillar_name = pillars[bp['pillar_id']]['pillar_name']
        mapping.setdefault(pillar_name, {})[bp['bp_id']] = check_mappings.get(bp['bp_id'], [])

    return {
        'metadata': {
            'originator': 'AWS',
            'shortname': 'WA',
            'fullname': 'AWS Well-Architected Framework',
            'description': 'Generated from the live AWS Well-Architected Framework documentation. Best practices without an automated Service Screener mapping are marked Not available.',
            '_': BASE_URL + 'framework.html',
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
    print('WA catalog synchronized: {} pillars, {} questions, {} best practices'.format(
        catalog['counts']['pillars'],
        catalog['counts']['questions'],
        catalog['counts']['best_practices'],
    ))


if __name__ == '__main__':
    main()
