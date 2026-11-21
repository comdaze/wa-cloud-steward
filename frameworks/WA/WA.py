import html
import json
import os

from frameworks.Framework import Framework


class WA(Framework):
    def __init__(self, data):
        super().__init__(data)
        self.best_practices = {}
        self.catalog = None

    def readFile(self):
        super().readFile()
        catalog_path = os.path.join(os.path.dirname(__file__), 'catalog.json')
        with open(catalog_path, encoding='utf-8') as source:
            catalog = json.load(source)
        if not catalog.get('valid'):
            raise ValueError('The bundled Well-Architected catalog failed validation')
        self.catalog = catalog
        self.best_practices = {
            best_practice['bp_id']: best_practice
            for best_practice in catalog['best_practices']
        }

    def gateCheck(self):
        mapped_ids = {
            best_practice_id
            for pillar in self.map.get('mapping', {}).values()
            for best_practice_id in pillar
        }
        map_source = self.map.get('catalog', {}).get('source', {})
        catalog_source = self.catalog.get('source', {})
        return (
            mapped_ids == set(self.best_practices)
            and map_source.get('sha256') == catalog_source.get('sha256')
        )

    def _hookPostItemActivity(self, title, section, checks, comp):
        best_practice = self.best_practices[section]
        heading = '<p><strong>{}</strong><br><a href="{}" target="_blank" rel="noopener noreferrer">AWS documentation</a></p>'.format(
            html.escape(best_practice['bp_title']),
            html.escape(best_practice['bp_url'], quote=True),
        )
        return title, section, heading + checks, comp
