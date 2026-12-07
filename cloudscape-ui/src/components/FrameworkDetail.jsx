import { useState, useMemo } from 'react';
import { useParams } from 'react-router-dom';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Box from '@cloudscape-design/components/box';
import PieChart from '@cloudscape-design/components/pie-chart';
import BarChart from '@cloudscape-design/components/bar-chart';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Badge from '@cloudscape-design/components/badge';
import Link from '@cloudscape-design/components/link';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Button from '@cloudscape-design/components/button';
import Pagination from '@cloudscape-design/components/pagination';
import Tabs from '@cloudscape-design/components/tabs';

import ProgressBar from '@cloudscape-design/components/progress-bar';
import StatusIndicator from '@cloudscape-design/components/status-indicator';

import { getFrameworkData } from '../utils/dataLoader';
import { renderHtml, decodeHtml } from '../utils/htmlDecoder';
import { useI18n } from '../i18n/I18nProvider';

/**
 * Parse framework description HTML into React elements with Cloudscape StatusIndicator
 * Replaces invisible Font Awesome icons + Bootstrap classes with native Cloudscape components
 */
const htmlToText = (fragment) => decodeHtml((fragment || '').replace(/<[^>]*>/g, ''));

/**
 * Split one affected-resources line, "<b>[region]</b>id1, id2", into plain text.
 * The identifiers come from the scanned account and are rendered as React text.
 */
const parseResourceLine = (line) => {
  const match = line.match(/^\s*<b>\[(.*?)\]<\/b>([\s\S]*)$/i);
  return match
    ? { region: htmlToText(match[1]), text: htmlToText(match[2]) }
    : { region: null, text: htmlToText(line) };
};

const DescriptionRenderer = ({ html }) => {
  if (!html) return null;
  // Parse the HTML exactly as Framework.py produced it. Scanned-account values in it are
  // entity-escaped, so it is never entity-decoded before it can reach the DOM.

  // Extract the h4 title if present
  const titleMatch = html.match(/<h4>(.*?)<\/h4>/i);
  const title = titleMatch ? htmlToText(titleMatch[1]) : null;

  // Parse each <dt> block into structured items
  const items = [];
  // Match pass, fail and not-evaluated (warning) patterns
  const dtRegex = /<dt\s+class='text-(danger|success|warning)'>\s*<i\s+class='fas fa-(?:times|check|question-circle)'><\/i>\s*\[([^\]]+)\](.*?)<\/dt>([\s\S]*?)(?=<dt |<\/dl>|$)/gi;
  const STATUS = { success: 'pass', danger: 'fail', warning: 'unknown' };
  let match;
  while ((match = dtRegex.exec(html)) !== null) {
    const status = STATUS[match[1].toLowerCase()];
    const checkId = htmlToText(match[2]);
    // Clean up the label text after checkId (e.g., " - Enable MFA on root user</i>")
    const label = htmlToText((match[3] || '').replace(/<\/?i>/gi, '')).replace(/^\s*-\s*/, '').trim();
    // Extract affected resources from <ul><li> blocks
    const resourceHtml = match[4] || '';
    const resources = [];
    const liRegex = /<li>(.*?)<\/li>/gi;
    let liMatch;
    while ((liMatch = liRegex.exec(resourceHtml)) !== null) {
      resources.push(parseResourceLine(liMatch[1]));
    }
    items.push({ status, checkId, label, resources });
  }

  // No structured items: the cell holds repo-authored framework text (e.g. emptyCheckDefaultMsg).
  if (items.length === 0) {
    return <div dangerouslySetInnerHTML={{ __html: html.replace(/<i\s+class='fas[^']*'><\/i>/gi, '') }} />;
  }

  return (
    <SpaceBetween size="xxs">
      {title && <Box variant="small" fontWeight="bold">{title}</Box>}
      {items.map((item, i) => (
        <div key={i} style={{ padding: '2px 0' }}>
          <StatusIndicator type={{ pass: 'success', fail: 'error', unknown: 'warning' }[item.status]}>
            <Box variant="code" display="inline">{item.checkId}</Box>
            {item.label && <span> — {item.label}</span>}
          </StatusIndicator>
          {item.resources.length > 0 && (
            <Box padding={{ left: 'l' }} color="text-body-secondary" fontSize="body-s">
              {item.resources.map((r, j) => (
                <div key={j}>
                  {r.region !== null && <b>[{r.region}]</b>}
                  {r.text}
                </div>
              ))}
            </Box>
          )}
        </div>
      ))}
    </SpaceBetween>
  );
};

/**
 * FrameworkDetail component - displays compliance framework reports
 * Requirements: 6.1, 6.2, 6.3, 6.4, 6.5
 */
const FrameworkDetail = ({ data }) => {
  const { t } = useI18n();
  const { frameworkName } = useParams();
  
  // Get framework data
  const frameworkData = getFrameworkData(data, frameworkName);
  
  // Table state
  const [filteringText, setFilteringText] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sortingColumn, setSortingColumn] = useState({ sortingField: 'category' });
  const [sortingDescending, setSortingDescending] = useState(false);
  const [currentPageIndex, setCurrentPageIndex] = useState(1);
  const pageSize = 50;
  
  // If framework not found
  if (!frameworkData) {
    return (
      <Container>
        <Box textAlign="center" padding={{ vertical: 'xxl' }}>
          <Box variant="h2" color="text-status-error">
            {t('report.framework.notFound')}
          </Box>
          <Box variant="p" color="text-status-inactive">
            {t('report.framework.notFoundBody', { name: frameworkName })}
          </Box>
        </Box>
      </Container>
    );
  }

  const { metadata, summary, details } = frameworkData;
  
  // Calculate summary statistics
  const summaryStats = useMemo(() => {
    if (!summary || !summary.mcn) {
      return { notAvailable: 0, compliant: 0, needAttention: 0, total: 0 };
    }
    
    const [notAvailable, compliant, needAttention] = summary.mcn;
    return {
      notAvailable,
      compliant,
      needAttention,
      total: notAvailable + compliant + needAttention
    };
  }, [summary]);

  // Prepare pie chart data
  const pieChartData = useMemo(() => {
    return [
      { title: t('report.framework.notAvailable'), value: summaryStats.notAvailable, color: '#17a2b8' },
      { title: t('report.framework.compliant'), value: summaryStats.compliant, color: '#28a745' },
      { title: t('report.framework.needAttention'), value: summaryStats.needAttention, color: '#dc3545' }
    ].filter(item => item.value > 0);
  }, [summaryStats, t]);

  // Prepare bar chart data
  const barChartData = useMemo(() => {
    if (!summary || !summary.stats) return [];
    
    return Object.entries(summary.stats).map(([category, values]) => ({
      x: category,
      y: values[0] + values[1] + values[2], // Total
      notAvailable: values[0],
      compliant: values[1],
      needAttention: values[2]
    }));
  }, [summary]);

  // Compliance percentage per category
  const categoryCompliance = useMemo(() => {
    if (!summary || !summary.stats) return [];
    return Object.entries(summary.stats).map(([category, values]) => {
      const [na, compliant, needAttention] = values;
      const assessed = compliant + needAttention;
      const pct = assessed > 0 ? Math.round((compliant / assessed) * 100) : null;
      return { category, na, compliant, needAttention, total: na + compliant + needAttention, assessed, pct };
    });
  }, [summary]);

  // Prepare table data from details array
  // Details format: [Category, Rule ID, Compliance Status, Description, Reference]
  const tableItems = useMemo(() => {
    if (!details || !Array.isArray(details)) return [];
    
    return details.map((row, index) => ({
      id: index,
      category: row[0] || '',
      ruleId: row[1] || '',
      complianceStatus: row[2], // 0 = Not Available, 1 = Compliant, -1 = Need Attention
      description: row[3] || '',
      reference: row[4] || ''
    }));
  }, [details]);

  // Filter table items
  const filteredItems = useMemo(() => {
    let items = tableItems;
    
    // Status filter
    if (statusFilter === 'needAttention') {
      items = items.filter(item => item.complianceStatus === -1);
    } else if (statusFilter === 'compliant') {
      items = items.filter(item => item.complianceStatus === 1);
    } else if (statusFilter === 'notAvailable') {
      items = items.filter(item => item.complianceStatus === 0);
    }
    
    // Text filter
    if (filteringText) {
      const lowerFilter = filteringText.toLowerCase();
      items = items.filter(item => 
        item.category.toLowerCase().includes(lowerFilter) ||
        item.ruleId.toLowerCase().includes(lowerFilter) ||
        item.description.toLowerCase().includes(lowerFilter)
      );
    }
    
    return items;
  }, [tableItems, filteringText, statusFilter]);

  // Sort table items
  const sortedItems = useMemo(() => {
    const items = [...filteredItems];
    
    if (!sortingColumn.sortingField) return items;
    
    items.sort((a, b) => {
      let aVal = a[sortingColumn.sortingField];
      let bVal = b[sortingColumn.sortingField];
      
      // Handle compliance status sorting
      if (sortingColumn.sortingField === 'complianceStatus') {
        aVal = aVal === 1 ? 2 : aVal === -1 ? 0 : 1; // Sort: Need Attention, Not Available, Compliant
        bVal = bVal === 1 ? 2 : bVal === -1 ? 0 : 1;
      }
      
      if (typeof aVal === 'string') {
        return sortingDescending 
          ? bVal.localeCompare(aVal)
          : aVal.localeCompare(bVal);
      }
      
      return sortingDescending ? bVal - aVal : aVal - bVal;
    });
    
    return items;
  }, [filteredItems, sortingColumn, sortingDescending]);

  // Paginate items
  const paginatedItems = useMemo(() => {
    const startIndex = (currentPageIndex - 1) * pageSize;
    return sortedItems.slice(startIndex, startIndex + pageSize);
  }, [sortedItems, currentPageIndex]);

  // Get compliance status badge
  const getComplianceBadge = (status) => {
    if (status === 1) {
      return <Badge color="green">{t('report.framework.compliant')}</Badge>;
    } else if (status === -1) {
      return <Badge color="red">{t('report.framework.needAttention')}</Badge>;
    } else {
      return <Badge color="blue">{t('report.framework.notAvailable')}</Badge>;
    }
  };

  // Export to CSV
  const exportToCSV = () => {
    const headers = [t('report.framework.category'), t('report.framework.ruleId'), t('report.framework.status'), t('report.framework.description'), t('report.framework.reference')];
    const csvRows = [headers.join(',')];
    
    sortedItems.forEach(item => {
      const status = item.complianceStatus === 1 ? t('report.framework.compliant')
        : item.complianceStatus === -1 ? t('report.framework.needAttention')
        : t('report.framework.notAvailable');
      
      const row = [
        `"${item.category.replace(/"/g, '""')}"`,
        `"${item.ruleId.replace(/"/g, '""')}"`,
        `"${status}"`,
        `"${item.description.replace(/<[^>]*>/g, '').replace(/"/g, '""')}"`, // Strip HTML
        `"${item.reference.replace(/<[^>]*>/g, '').replace(/"/g, '""')}"` // Strip HTML
      ];
      csvRows.push(row.join(','));
    });
    
    const csvContent = csvRows.join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    const url = URL.createObjectURL(blob);
    
    link.setAttribute('href', url);
    link.setAttribute('download', `${frameworkName}_compliance.csv`);
    link.style.visibility = 'hidden';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  // Table column definitions
  const columnDefinitions = [
    {
      id: 'category',
      header: t('report.framework.category'),
      cell: item => item.category,
      sortingField: 'category',
      width: 150
    },
    {
      id: 'ruleId',
      header: t('report.framework.ruleId'),
      cell: item => item.ruleId,
      sortingField: 'ruleId',
      width: 120
    },
    {
      id: 'complianceStatus',
      header: t('report.framework.status'),
      cell: item => getComplianceBadge(item.complianceStatus),
      sortingField: 'complianceStatus',
      width: 150
    },
    {
      id: 'description',
      header: t('report.framework.description'),
      cell: item => <DescriptionRenderer html={item.description} />,
      width: 400
    },
    {
      id: 'reference',
      header: t('report.framework.reference'),
      cell: item => (
        <Box>
          <div dangerouslySetInnerHTML={renderHtml(item.reference)} />
        </Box>
      ),
      width: 200
    }
  ];

  return (
    <SpaceBetween size="l">
      <Header 
        variant="h1"
        description={metadata?.description || t('report.framework.defaultDescription')}
      >
        {metadata?.fullname || frameworkName.toUpperCase()}
      </Header>
      
      {/* Framework metadata */}
      <Container
        header={
          <Header variant="h2">
            {t('report.framework.info')}
          </Header>
        }
      >
        <SpaceBetween size="m">
          <Box>
            <Box variant="awsui-key-label">{t('report.framework.framework')}</Box>
            <Box>{metadata?.fullname || frameworkName}</Box>
          </Box>
          <Box>
            <Box variant="awsui-key-label">{t('report.framework.shortName')}</Box>
            <Box>{metadata?.shortname || frameworkName}</Box>
          </Box>
          {metadata?._ && (
            <Box>
              <Box variant="awsui-key-label">{t('report.framework.reference')}</Box>
              <Link href={metadata._} external>
                {t('report.framework.readMore')}
              </Link>
            </Box>
          )}
        </SpaceBetween>
      </Container>

      {/* Summary statistics */}
      <Container
        header={
          <Header 
            variant="h2"
            description={t('report.framework.total', { n: summaryStats.total })}
          >
            {t('report.framework.summary')}
          </Header>
        }
      >
        <ColumnLayout columns={3} variant="text-grid">
          <div>
            <Box variant="awsui-key-label">{t('report.framework.notAvailable')}</Box>
            <Box fontSize="display-l" fontWeight="bold" color="text-status-info">
              {summaryStats.notAvailable}
            </Box>
          </div>
          <div>
            <Box variant="awsui-key-label">{t('report.framework.compliant')}</Box>
            <Box fontSize="display-l" fontWeight="bold" color="text-status-success">
              {summaryStats.compliant}
            </Box>
          </div>
          <div>
            <Box variant="awsui-key-label">{t('report.framework.needAttention')}</Box>
            <Box fontSize="display-l" fontWeight="bold" color="text-status-error">
              {summaryStats.needAttention}
            </Box>
          </div>
        </ColumnLayout>
      </Container>

      {/* Pie chart */}
      <Container
        header={
          <Header variant="h2">
            {t('report.framework.distribution')}
          </Header>
        }
      >
        <PieChart
          data={pieChartData}
          detailPopoverContent={(datum) => [
            { key: t('report.framework.statusKey'), value: datum.title },
            { key: t('report.framework.count'), value: datum.value },
            { 
              key: t('report.framework.percentage'), 
              value: `${((datum.value / summaryStats.total) * 100).toFixed(1)}%` 
            }
          ]}
          segmentDescription={(datum, sum) => 
            t('report.framework.segment', { n: datum.value, pct: ((datum.value / sum) * 100).toFixed(1) })
          }
          ariaLabel={t('report.framework.distribution')}
          ariaDescription={t('report.framework.pieDesc')}
          hideFilter
          size="medium"
          variant="donut"
          innerMetricDescription={t('report.framework.controls')}
          innerMetricValue={summaryStats.total.toString()}
        />
      </Container>

      {/* Bar chart */}
      <Container
        header={
          <Header variant="h2">
            {t('report.framework.breakdown')}
          </Header>
        }
      >
        <BarChart
          series={[
            {
              title: t('report.framework.notAvailable'),
              type: 'bar',
              data: barChartData.map(d => ({ x: d.x, y: d.notAvailable })),
              color: '#17a2b8'
            },
            {
              title: t('report.framework.compliant'),
              type: 'bar',
              data: barChartData.map(d => ({ x: d.x, y: d.compliant })),
              color: '#28a745'
            },
            {
              title: t('report.framework.needAttention'),
              type: 'bar',
              data: barChartData.map(d => ({ x: d.x, y: d.needAttention })),
              color: '#dc3545'
            }
          ]}
          xDomain={barChartData.map(d => d.x)}
          yDomain={[0, Math.max(...barChartData.map(d => d.y))]}
          xTitle={t('report.framework.category')}
          yTitle={t('report.framework.numControls')}
          ariaLabel={t('report.framework.breakdown')}
          ariaDescription={t('report.framework.barDesc')}
          height={300}
          stackedBars
          hideFilter
        />
      </Container>

      {/* Compliance percentage per category */}
      {categoryCompliance.length > 0 && (
        <Container
          header={
            <Header
              variant="h2"
              description={t('report.framework.rateDesc')}
            >
              {t('report.framework.rate')}
            </Header>
          }
        >
          <ColumnLayout columns={2}>
            {categoryCompliance.map(c => (
              <ProgressBar
                key={c.category}
                value={c.pct ?? 0}
                label={c.category}
                description={
                  <span>
                    <span style={{color:'#037f0c',fontWeight:600}}>{t('report.framework.nCompliant', { n: c.compliant })}</span>
                    {t('report.framework.sep')}
                    <span style={{color:'#d91515',fontWeight:600}}>{t('report.framework.nNeedAttention', { n: c.needAttention })}</span>
                    {c.na > 0 && <>{t('report.framework.sep')}<span style={{color:'#0972d3',fontWeight:600}}>{t('report.framework.nNotAvailable', { n: c.na })}</span></>}
                  </span>
                }
                status={c.pct === null ? 'error' : 'success'}
                resultText={c.pct === null ? t('report.framework.noAssessed') : t('report.framework.pctCompliant', { pct: c.pct, compliant: c.compliant, assessed: c.assessed })}
              />
            ))}
          </ColumnLayout>
        </Container>
      )}

      {/* Compliance details table */}
      <Table
        columnDefinitions={columnDefinitions}
        items={paginatedItems}
        sortingColumn={sortingColumn}
        sortingDescending={sortingDescending}
        onSortingChange={({ detail }) => {
          setSortingColumn({ sortingField: detail.sortingColumn.sortingField });
          setSortingDescending(detail.isDescending);
        }}
        header={
          <Header
            variant="h2"
            counter={`(${sortedItems.length})`}
            actions={
              <Button
                iconName="download"
                onClick={exportToCSV}
                disabled={sortedItems.length === 0}
              >
                {t('report.framework.export')}
              </Button>
            }
          >
            {t('report.framework.details')}
          </Header>
        }
        filter={
          <SpaceBetween size="xs">
            <Tabs
              activeTabId={statusFilter}
              onChange={({ detail }) => {
                setStatusFilter(detail.activeTabId);
                setCurrentPageIndex(1);
              }}
              tabs={[
                { id: 'all', label: t('report.framework.tabAll', { n: tableItems.length }) },
                { id: 'needAttention', label: t('report.framework.tabNeedAttention', { n: tableItems.filter(i => i.complianceStatus === -1).length }) },
                { id: 'compliant', label: t('report.framework.tabCompliant', { n: tableItems.filter(i => i.complianceStatus === 1).length }) },
                { id: 'notAvailable', label: t('report.framework.tabNotAvailable', { n: tableItems.filter(i => i.complianceStatus === 0).length }) },
              ]}
            />
            <TextFilter
              filteringText={filteringText}
              filteringPlaceholder={t('report.framework.find')}
              filteringAriaLabel={t('report.framework.filter')}
              onChange={({ detail }) => {
                setFilteringText(detail.filteringText);
                setCurrentPageIndex(1);
              }}
            />
          </SpaceBetween>
        }
        pagination={
          <Pagination
            currentPageIndex={currentPageIndex}
            pagesCount={Math.ceil(sortedItems.length / pageSize)}
            onChange={({ detail }) => setCurrentPageIndex(detail.currentPageIndex)}
            ariaLabels={{
              nextPageLabel: t('report.findings.next'),
              previousPageLabel: t('report.findings.previous'),
              pageLabel: pageNumber => t('report.findings.page', { n: pageNumber })
            }}
          />
        }
        empty={
          <Box textAlign="center" color="inherit">
            <Box variant="p" color="inherit">
              {t('report.framework.noControls')}
            </Box>
          </Box>
        }
        wrapLines
      />
    </SpaceBetween>
  );
};

export { DescriptionRenderer };
export default FrameworkDetail;
