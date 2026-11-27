import re
from utils.CustomPage.CustomPageBuilder import CustomPageBuilder
from utils.HtmlEscape import escapeHtml, escapeCheckValue

# TA.py prefixes the recommendation name with a status badge and suffixes the
# source; rebuild that markup here from validated parts instead of trusting it.
_FINDING_CELL = re.compile(
    r"^<span class='badge badge-(success|danger|warning)'>([A-Za-z_]+)</span> (.*?)(?: <i>\(Source: ([\w.-]+)\)</i>)?$",
    re.DOTALL,
)


def _findingCell(value):
    match = _FINDING_CELL.match(str(value))
    if not match:
        return escapeHtml(value)
    badge, status, name, source = match.groups()
    cell = "<span class='badge badge-{}'>{}</span> {}".format(badge, escapeHtml(status), escapeHtml(name))
    if source:
        cell += " <i>(Source: {})</i>".format(escapeHtml(source))
    return cell


class TAPageBuilder(CustomPageBuilder):
    hasError = False
    def customPageInit(self):
        if not self.data.taError == '':
            self.hasError = True
            
        return

    def buildContentSummary_customPage(self):
        # Trusted Advisor text (errors, names, descriptions) comes from the API or
        # the file cache, so every value is escaped before it reaches CPTA.html.
        if self.hasError:
            return ["<span>{}</span>".format(escapeHtml(self.data.taError))]
        failed = getattr(self.data, 'failedPillars', {}) or {}
        if failed:
            items = ''.join('<li><b>{}</b>: {}</li>'.format(escapeHtml(p), escapeHtml(r)) for p, r in sorted(failed.items()))
            return ["<div class='text-warning'>Not evaluated (not counted as zero findings):<ul>{}</ul></div>".format(items)]

        pass

    def buildContentDetail_customPage(self):
        if self.hasError:
            return

        output = []
        
        for pillar, pillarInfo in self.data.taFindings.items():
            rows = pillarInfo[0]
            head = pillarInfo[1]
            summ = pillarInfo[2]

            op = self.formatOutput(pillar, head, rows)

            cardTitle = "{} <span class='badge badge-danger'>{} Error</span> <span class='badge badge-warning'>{} Warning</span> <span class='badge badge-success'>{} Ok</span>".format(
                escapeHtml(pillar), escapeHtml(summ.get('Error', 0)), escapeHtml(summ.get('Warning', 0)), escapeHtml(summ.get('OK', 0)))

            card = self.generateCard(pid=self.getHtmlId(re.sub(r'[^A-Za-z0-9_-]', '', str(pillar))), html=op, cardClass='primary', title=cardTitle, titleBadge='', collapse=True, noPadding=False)
            items = [[card, '']]
        
            output.append(self.generateRowWithCol(12, items, "data-context='settingTable'"))

        return output

    def formatOutput(self, title, thead, rowInfo):
        htmlO = []
        htmlO.append("<table class='table table-bordered table-hover'>")
        
        fieldSize = len(thead)
        for headInfo in thead:
            htmlO.append(f"<th>{escapeHtml(headInfo)}</th>")

        for row in rowInfo:
            htmlO.append("<tr data-widget='expandable-table' aria-expanded='false'>")
            for i in range(fieldSize):
                value = row[i] if i < len(row) else ''
                htmlO.append(f"<td>{_findingCell(value) if i == 1 else escapeHtml(value)}</td>")
            htmlO.append("</tr>")
            description = row[fieldSize] if len(row) > fieldSize else ''
            # Trusted Advisor descriptions use <b> and <br>; nothing else survives.
            htmlO.append("<tr class='expandable-body d-none'><td colspan={}><p style='display: none;'>{}</p></td></tr>".format(fieldSize, escapeCheckValue(description)))

        htmlO.append("</table>")
        return ''.join(htmlO)
