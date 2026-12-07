import React, { useState, useEffect, useMemo } from 'react';
import { useParams } from 'react-router-dom';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Box from '@cloudscape-design/components/box';
import Badge from '@cloudscape-design/components/badge';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Link from '@cloudscape-design/components/link';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import BarChart from '@cloudscape-design/components/bar-chart';
import PieChart from '@cloudscape-design/components/pie-chart';
import Select from '@cloudscape-design/components/select';
import TextFilter from '@cloudscape-design/components/text-filter';
import Grid from '@cloudscape-design/components/grid';
import Table from '@cloudscape-design/components/table';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Alert from '@cloudscape-design/components/alert';

import { 
  loadReportData,
  getServiceData, 
  getServiceFindings 
} from '../utils/dataLoader';
import {
  formatServiceName,
  countAffectedResources,
  countRemediableFindings,
  getImpactTags,
  parseLinks
} from '../utils/formatters';
import { renderHtml } from '../utils/htmlDecoder';
import { useI18n } from '../i18n/I18nProvider';
import RemediationSection from './RemediationSection';

/**
 * ServiceDetail component - shows detailed findings for a specific service
 */
const ServiceDetail = () => {
  const { serviceName } = useParams();
  const { t } = useI18n();
  const [reportData, setReportData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [searchText, setSearchText] = useState('');
  const [severityFilter, setSeverityFilter] = useState({ value: 'all' });
  const [categoryFilter, setCategoryFilter] = useState({ value: 'all' });
  const [showQuickWins, setShowQuickWins] = useState(false);
  const [expandedFindings, setExpandedFindings] = useState(new Set());

  // Expand/Collapse All functions
  const expandAllFindings = () => {
    const allFindingIds = filteredFindings.map(finding => finding.ruleName);
    setExpandedFindings(new Set(allFindingIds));
  };

  const collapseAllFindings = () => {
    setExpandedFindings(new Set());
  };

  const toggleFinding = (findingId) => {
    const newExpanded = new Set(expandedFindings);
    if (newExpanded.has(findingId)) {
      newExpanded.delete(findingId);
    } else {
      newExpanded.add(findingId);
    }
    setExpandedFindings(newExpanded);
  };

  // Quick Win logic (formerly low-hanging fruit)
  const isQuickWin = (finding) => {
    return finding.downtime === 0 && 
           finding.additionalCost === 0 && 
           finding.needFullTest === 0;
  };

  // Impact indicators helper
  const getImpactIndicators = (finding) => {
    const indicators = [];
    
    if (finding.downtime !== 0) {
      indicators.push({
        type: 'downtime',
        label: t('report.svc.downtime'),
        color: 'red',
        icon: '⏱️'
      });
    }
    
    if (finding.additionalCost === 1) {
      indicators.push({
        type: 'cost',
        label: t('report.svc.cost'),
        color: 'orange',
        icon: '💰'
      });
    } else if (finding.additionalCost === -1) {
      indicators.push({
        type: 'savings',
        label: t('report.svc.savings'),
        color: 'green',
        icon: '💰'
      });
    }
    
    if (finding.needFullTest !== 0) {
      const testLabel = finding.needFullTest === 1 ? t('report.svc.testing') : t('report.svc.testingMaybe');
      indicators.push({
        type: 'testing',
        label: testLabel,
        color: 'blue',
        icon: '🧪'
      });
    }
    
    if (finding.slowness !== 0) {
      indicators.push({
        type: 'performance',
        label: t('report.svc.perf'),
        color: 'purple',
        icon: '⚡'
      });
    }
    
    return indicators;
  };
  
  // Load report data
  useEffect(() => {
    const loadData = async () => {
      try {
        const data = await loadReportData();
        setReportData(data);
      } catch (error) {
        console.error('Failed to load report data:', error);
      } finally {
        setLoading(false);
      }
    };
    
    loadData();
  }, []);
  
  // Get service data
  const serviceData = useMemo(() => {
    return reportData ? getServiceData(reportData, serviceName) : null;
  }, [reportData, serviceName]);
  
  const findings = useMemo(() => {
    return serviceData ? getServiceFindings(serviceData) : [];
  }, [serviceData]);
  
  // Helper functions (defined before useMemo hooks that use them)
  const getCriticalityIcon = (criticality) => {
    switch (criticality) {
      case 'H': return '🔴';
      case 'M': return '🟡';
      case 'L': return '🔵';
      case 'I': return '⚪';
      default: return '⚫';
    }
  };
  
  const getSeverityCardStyle = (criticality) => {
    switch (criticality) {
      case 'H': 
        return {
          backgroundColor: '#d13212',
          color: '#16191f',
          headerTextColor: '#16191f',
          categoryBgColor: '#d13212',
          categoryTextColor: 'white'
        };
      case 'M': 
        return {
          backgroundColor: '#ff9900',
          color: '#16191f',
          headerTextColor: '#16191f',
          categoryBgColor: '#ff9900',
          categoryTextColor: 'white'
        };
      case 'L': 
        return {
          backgroundColor: '#0073bb',
          color: '#16191f',
          headerTextColor: '#16191f',
          categoryBgColor: '#0073bb',
          categoryTextColor: 'white'
        };
      case 'I': 
        return {
          backgroundColor: '#f2f3f3',
          color: '#16191f',
          headerTextColor: '#16191f',
          categoryBgColor: '#545b64',
          categoryTextColor: 'white'
        };
      default: 
        return {
          backgroundColor: '#f9f9f9',
          color: '#16191f',
          headerTextColor: '#16191f',
          categoryBgColor: '#545b64',
          categoryTextColor: 'white'
        };
    }
  };
  
  const getCategoryStyle = (category) => {
    const styles = {
      'S': { backgroundColor: '#d13212', color: 'white', label: t('report.svc.cat.security') },
      'R': { backgroundColor: '#f012be', color: 'white', label: t('report.svc.cat.reliability') },
      'C': { backgroundColor: '#0073bb', color: 'white', label: t('report.svc.cat.costOps') },
      'P': { backgroundColor: '#1d8102', color: 'white', label: t('report.svc.cat.performance') },
      'O': { backgroundColor: '#ff851b', color: 'white', label: t('report.svc.cat.opsExcellence') }
    };
    return styles[category] || { backgroundColor: '#545b64', color: 'white', label: category };
  };
  
  // Calculate metrics
  const metrics = useMemo(() => {
    if (!serviceData) return null;
    
    const stats = serviceData.stats || {};
    const totalFindings = findings.length;
    const quickWinCount = findings.filter(finding => isQuickWin(finding)).length;
    
    const formatTime = (seconds) => {
      if (!seconds || seconds === 0) return '0s';
      return `${Math.round(parseFloat(seconds))}s`;
    };
    
    return {
      resources: stats.resources || 0,
      totalFindings,
      rulesExecuted: stats.rules || 0,
      uniqueRules: stats.checksCount || 0,  // Use checksCount from stats, not calculated from findings
      suppressed: stats.suppressed || 0,
      timespent: formatTime(stats.timespent),
      quickWins: quickWinCount,
      remediable: countRemediableFindings(findings)
    };
  }, [serviceData, findings]);
  
  // Filter and sort findings
  const filteredFindings = useMemo(() => {
    let filtered = [...findings];
    
    // Apply search filter
    if (searchText) {
      const search = searchText.toLowerCase();
      filtered = filtered.filter(finding => 
        finding.ruleName?.toLowerCase().includes(search) ||
        finding.shortDesc?.toLowerCase().includes(search) ||
        finding['^description']?.toLowerCase().includes(search)
      );
    }
    
    // Apply severity filter
    if (severityFilter.value !== 'all') {
      filtered = filtered.filter(finding => finding.criticality === severityFilter.value);
    }
    
    // Apply category filter
    if (categoryFilter.value !== 'all') {
      filtered = filtered.filter(finding => finding.__categoryMain === categoryFilter.value);
    }
    
    // Apply quick wins filter
    if (showQuickWins) {
      filtered = filtered.filter(finding => isQuickWin(finding));
    }
    
    return filtered;
  }, [findings, searchText, severityFilter, categoryFilter, showQuickWins]);
  
  const sortedFindings = useMemo(() => {
    const criticalityOrder = { 'H': 0, 'M': 1, 'L': 2, 'I': 3 };
    return [...filteredFindings].sort((a, b) => {
      const orderA = criticalityOrder[a.criticality] ?? 4;
      const orderB = criticalityOrder[b.criticality] ?? 4;
      return orderA - orderB;
    });
  }, [filteredFindings]);
  
  // Chart data
  const chartData = useMemo(() => {
    if (!findings.length) return { severityChart: [], categoryChart: [] };
    
    // Group findings by region and severity for stacked bar chart
    const regionSeverityData = {};
    const categoryCounts = {};
    
    findings.forEach(finding => {
      // Extract regions from affected resources
      const affectedResources = finding.__affectedResources || {};
      const regions = Object.keys(affectedResources);
      
      // If no regions in affected resources, try to get from finding data
      if (regions.length === 0) {
        // Fallback: use a default region or extract from other fields
        regions.push('Global');
      }
      
      regions.forEach(region => {
        if (!regionSeverityData[region]) {
          regionSeverityData[region] = { 'H': 0, 'M': 0, 'L': 0, 'I': 0 };
        }
        
        // Count by severity for this region
        if (regionSeverityData[region].hasOwnProperty(finding.criticality)) {
          regionSeverityData[region][finding.criticality]++;
        }
      });
      
      // Count by category for pie chart
      const category = finding.__categoryMain;
      if (category) {
        categoryCounts[category] = (categoryCounts[category] || 0) + 1;
      }
    });
    
    // Create stacked bar chart data
    const regions = Object.keys(regionSeverityData).sort();
    const severityChart = regions.map(region => ({
      x: region,
      y: regionSeverityData[region]['H'] + regionSeverityData[region]['M'] + 
          regionSeverityData[region]['L'] + regionSeverityData[region]['I']
    }));
    
    // Create series data for stacked bars
    const stackedSeries = [
      {
        title: t('report.svc.sev.high'),
        type: 'bar',
        data: regions.map(region => ({ x: region, y: regionSeverityData[region]['H'] })),
        color: '#d13212'
      },
      {
        title: t('report.svc.sev.medium'), 
        type: 'bar',
        data: regions.map(region => ({ x: region, y: regionSeverityData[region]['M'] })),
        color: '#ff9900'
      },
      {
        title: t('report.svc.sev.low'),
        type: 'bar', 
        data: regions.map(region => ({ x: region, y: regionSeverityData[region]['L'] })),
        color: '#0073bb'
      },
      {
        title: t('report.svc.sev.info'),
        type: 'bar',
        data: regions.map(region => ({ x: region, y: regionSeverityData[region]['I'] })),
        color: '#545b64'
      }
    ].filter(series => series.data.some(item => item.y > 0));
    
    const categoryChart = Object.entries(categoryCounts).map(([category, count]) => {
      const style = getCategoryStyle(category);
      return {
        title: style.label,
        value: count,
        color: style.backgroundColor
      };
    });
    
    // Calculate affected resources by severity
    const severityResources = { 'H': 0, 'M': 0, 'L': 0, 'I': 0 };
    findings.forEach(finding => {
      const severity = finding.criticality;
      if (severityResources.hasOwnProperty(severity)) {
        const resourceCount = countAffectedResources(finding.__affectedResources || {});
        severityResources[severity] += resourceCount;
      }
    });
    
    // Severity distribution table data
    const totalFindings = findings.length;
    const severityData = [
      {
        severity: t('report.svc.sev.high'),
        icon: '🔴',
        count: Object.values(regionSeverityData).reduce((sum, region) => sum + region.H, 0),
        resources: severityResources.H,
        color: 'text-status-error',
        barColor: '#d13212'
      },
      {
        severity: t('report.svc.sev.medium'),
        icon: '🟡',
        count: Object.values(regionSeverityData).reduce((sum, region) => sum + region.M, 0),
        resources: severityResources.M,
        color: 'text-status-warning',
        barColor: '#ff9900'
      },
      {
        severity: t('report.svc.sev.low'),
        icon: '🔵',
        count: Object.values(regionSeverityData).reduce((sum, region) => sum + region.L, 0),
        resources: severityResources.L,
        color: 'text-status-info',
        barColor: '#0073bb'
      },
      {
        severity: t('report.svc.sev.info'),
        icon: '⚪',
        count: Object.values(regionSeverityData).reduce((sum, region) => sum + region.I, 0),
        resources: severityResources.I,
        color: 'text-status-inactive',
        barColor: '#545b64'
      }
    ].map(item => ({
      ...item,
      percentage: totalFindings > 0 ? ((item.count / totalFindings) * 100).toFixed(1) : '0.0'
    })).filter(item => item.count > 0); // Only show severities that have findings
    
    return { 
      severityChart, 
      categoryChart, 
      stackedSeries,
      regions,
      severityTable: severityData
    };
  }, [findings, t]);
  

  
  // Filter options
  const severityOptions = [
    { label: t('report.svc.allSeverities'), value: 'all' },
    { label: t('report.svc.sev.high'), value: 'H' },
    { label: t('report.svc.sev.medium'), value: 'M' },
    { label: t('report.svc.sev.low'), value: 'L' },
    { label: t('report.svc.sev.informational'), value: 'I' }
  ];
  
  const categoryOptions = useMemo(() => {
    const categories = new Set(findings.map(f => f.__categoryMain).filter(Boolean));
    const options = [{ label: t('report.svc.allCategories'), value: 'all' }];
    
    categories.forEach(category => {
      const style = getCategoryStyle(category);
      options.push({ label: style.label, value: category });
    });
    
    return options;
  }, [findings, t]);
  
  // Loading state
  if (loading) {
    return (
      <Box textAlign="center" padding={{ vertical: 'xxl' }}>
        <Box variant="h2" color="text-status-inactive">{t('report.svc.loading')}</Box>
        <Box variant="p" color="text-status-inactive">
          {t('report.svc.loadingService', { service: formatServiceName(serviceName) })}
        </Box>
      </Box>
    );
  }
  
  // Service not found
  if (!serviceData) {
    return (
      <Box textAlign="center" padding={{ vertical: 'xxl' }}>
        <Box variant="h2" color="text-status-inactive">{t('report.svc.notFound')}</Box>
        <Box variant="p" color="text-status-inactive">
          {t('report.svc.notFoundBody', { name: serviceName })}
        </Box>
      </Box>
    );
  }
  
  return (
    <SpaceBetween size="l">
      {/* Page Header */}
      <Header
        variant="h1"
        description={t('report.svc.detailed', { service: formatServiceName(serviceName) })}
      >
        {formatServiceName(serviceName)}
      </Header>

      {metrics.remediable > 0 && (
        <Alert type="warning" header={t('report.svc.disclaimer')}>
          {t('report.svc.disclaimerBody')}
        </Alert>
      )}

      {/* Stats Section */}
      <Container
        header={
          <Header variant="h2" description={t('report.svc.statsDesc')}>
            {t('report.svc.stats')}
          </Header>
        }
      >
        <ColumnLayout columns={8} variant="default" minColumnWidth={120}>
          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.resources')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-info">
                {metrics.resources}
              </Box>
            </SpaceBetween>
          </Box>
          
          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.totalFindings')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-warning">
                {metrics.totalFindings}
              </Box>
            </SpaceBetween>
          </Box>
          
          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.rulesExecuted')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-success">
                {metrics.rulesExecuted}
              </Box>
            </SpaceBetween>
          </Box>
          
          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.uniqueRules')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-info">
                {metrics.uniqueRules}
              </Box>
            </SpaceBetween>
          </Box>
          
          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.suppressed')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-inactive">
                {metrics.suppressed}
              </Box>
            </SpaceBetween>
          </Box>
          
          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.quickWins')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-success">
                {metrics.quickWins}
              </Box>
            </SpaceBetween>
          </Box>
          
          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.cliFix')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-success">
                {metrics.remediable}
                <Box variant="small" display="inline"> / {metrics.totalFindings}</Box>
              </Box>
            </SpaceBetween>
          </Box>

          <Box padding="l" backgroundColor="background-container-content" borderRadius="s">
            <SpaceBetween size="xs">
              <Box variant="awsui-key-label">{t('report.svc.timeSpent')}</Box>
              <Box fontSize="display-l" fontWeight="bold">
                {metrics.timespent}
              </Box>
            </SpaceBetween>
          </Box>
        </ColumnLayout>
      </Container>
      
      {/* Charts Section - Expandable */}
      {findings.length > 0 && (
        <ExpandableSection
          headerText={t('report.svc.charts')}
          variant="container"
          defaultExpanded={false}
          headerDescription={t('report.svc.chartsDesc')}
        >
          <SpaceBetween size="l">
            {/* Full-width stacked bar chart for regions */}
            <div>
              <Box variant="h3" padding={{ bottom: 's' }}>{t('report.svc.byRegionSeverity')}</Box>
              <BarChart
                series={chartData.stackedSeries}
                xDomain={chartData.regions}
                yDomain={[0, Math.max(...chartData.severityChart.map(item => item.y), 1)]}
                xTitle={t('report.svc.region')}
                yTitle={t('report.svc.count')}
                height={400}
                stackedBars
                hideFilter
                legendTitle={t('report.svc.severity')}
              />
            </div>
            
            {/* Second row: Pie chart + Top Rules */}
            <Grid
              gridDefinition={[
                { colspan: { default: 12, xs: 6 } },
                { colspan: { default: 12, xs: 6 } }
              ]}
            >
              <div>
                <Box variant="h3" padding={{ bottom: 's' }}>{t('report.svc.byCategory')}</Box>
                <PieChart
                  data={chartData.categoryChart}
                  detailPopoverContent={(datum) => [
                    { key: t('report.svc.category'), value: datum.title },
                    { key: t('report.svc.findings'), value: datum.value },
                    { key: t('report.svc.percentage'), value: `${((datum.value / findings.length) * 100).toFixed(1)}%` }
                  ]}
                  segmentDescription={(datum) => t('report.svc.segment', { title: datum.title, n: datum.value, pct: ((datum.value / findings.length) * 100).toFixed(1) })}
                  height={300}
                  hideFilter
                  hideLegend
                />
              </div>
              
              <div>
                <Box variant="h3" padding={{ bottom: 's' }}>{t('report.svc.distribution')}</Box>
                <Table
                  columnDefinitions={[
                    {
                      id: 'severity',
                      header: t('report.svc.severity'),
                      cell: item => (
                        <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                          <span style={{ fontSize: '16px' }}>{item.icon}</span>
                          <span style={{ fontWeight: '500' }}>{item.severity}</span>
                        </SpaceBetween>
                      ),
                      width: 120
                    },
                    {
                      id: 'count',
                      header: t('report.svc.findings'),
                      cell: item => (
                        <Box fontSize="heading-s" fontWeight="bold" color={item.color}>
                          {item.count}
                        </Box>
                      ),
                      width: 70
                    },
                    {
                      id: 'resources',
                      header: t('report.svc.resources'),
                      cell: item => (
                        <Box fontSize="body-m" color="text-body-secondary">
                          {item.resources}
                        </Box>
                      ),
                      width: 80
                    },
                    {
                      id: 'percentage',
                      header: '%',
                      cell: item => (
                        <Box fontSize="body-m">
                          {item.percentage}%
                        </Box>
                      ),
                      width: 60
                    },
                    {
                      id: 'bar',
                      header: t('report.svc.distributionCol'),
                      cell: item => (
                        <div style={{ width: '100%', backgroundColor: '#f2f3f3', borderRadius: '4px', height: '8px', position: 'relative' }}>
                          <div
                            style={{
                              width: `${item.percentage}%`,
                              backgroundColor: item.barColor,
                              height: '100%',
                              borderRadius: '4px',
                              transition: 'width 0.3s ease'
                            }}
                          />
                        </div>
                      )
                    }
                  ]}
                  items={chartData.severityTable}
                  variant="borderless"
                  wrapLines
                />
              </div>
            </Grid>
          </SpaceBetween>
        </ExpandableSection>
      )}
      
      {/* Findings Section */}
      <Container
        header={
          <Header 
            variant="h2" 
            counter={`(${sortedFindings.length})`}
            description={t('report.svc.filterDesc')}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button 
                  variant="normal" 
                  onClick={expandAllFindings}
                  disabled={sortedFindings.length === 0}
                >
                  {t('report.svc.expandAll')}
                </Button>
                <Button 
                  variant="normal" 
                  onClick={collapseAllFindings}
                  disabled={sortedFindings.length === 0}
                >
                  {t('report.svc.collapseAll')}
                </Button>
              </SpaceBetween>
            }
          >
            {t('report.svc.findings')}
          </Header>
        }
      >
        {/* Filters */}
        <SpaceBetween size="m">
          <Grid
            gridDefinition={[
              { colspan: { default: 12, xs: 6 } },
              { colspan: { default: 12, xs: 3 } },
              { colspan: { default: 12, xs: 3 } }
            ]}
          >
            <TextFilter
              filteringText={searchText}
              filteringPlaceholder={t('report.svc.search')}
              filteringAriaLabel={t('report.findings.filter')}
              onChange={({ detail }) => setSearchText(detail.filteringText)}
            />
            
            <Select
              selectedOption={severityOptions.find(o => o.value === severityFilter.value)}
              onChange={({ detail }) => setSeverityFilter(detail.selectedOption)}
              options={severityOptions}
              placeholder={t('report.svc.filterSeverity')}
            />
            
            <Select
              selectedOption={categoryOptions.find(o => o.value === categoryFilter.value) || categoryOptions[0]}
              onChange={({ detail }) => setCategoryFilter(detail.selectedOption)}
              options={categoryOptions}
              placeholder={t('report.svc.filterCategory')}
            />
          </Grid>
          
          {/* Quick Wins Filter */}
          <Checkbox
            checked={showQuickWins}
            onChange={({ detail }) => setShowQuickWins(detail.checked)}
          >
            {t('report.svc.quickOnly', { n: metrics?.quickWins || 0 })}
          </Checkbox>
          
          {/* Impact Indicators Legend */}
          <Container
            header={
              <Header variant="h3">
                {t('report.svc.legend')}
              </Header>
            }
          >
            <Grid
              gridDefinition={[
                { colspan: { default: 12, xs: 6, s: 4, m: 3, l: 2 } },
                { colspan: { default: 12, xs: 6, s: 4, m: 3, l: 2 } },
                { colspan: { default: 12, xs: 6, s: 4, m: 3, l: 2 } },
                { colspan: { default: 12, xs: 6, s: 4, m: 3, l: 2 } },
                { colspan: { default: 12, xs: 6, s: 4, m: 3, l: 2 } },
                { colspan: { default: 12, xs: 6, s: 4, m: 3, l: 2 } }
              ]}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{
                  backgroundColor: '#d4edda',
                  color: '#155724',
                  padding: '4px 8px',
                  borderRadius: '4px',
                  fontSize: '12px',
                  fontWeight: '600'
                }}>
                  🍃 {t('report.svc.quickWin')}
                </span>
                <Box variant="small">{t('report.svc.legendQuick')}</Box>
              </div>
              
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{
                  backgroundColor: '#f8d7da',
                  color: '#721c24',
                  padding: '4px 8px',
                  borderRadius: '4px',
                  fontSize: '12px',
                  fontWeight: '500'
                }}>
                  ⏱️
                </span>
                <Box variant="small">{t('report.svc.legendDowntime')}</Box>
              </div>
              
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{
                  backgroundColor: '#fff3cd',
                  color: '#856404',
                  padding: '4px 8px',
                  borderRadius: '4px',
                  fontSize: '12px',
                  fontWeight: '500'
                }}>
                  💰
                </span>
                <Box variant="small">{t('report.svc.legendCost')}</Box>
              </div>
              
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{
                  backgroundColor: '#d4edda',
                  color: '#155724',
                  padding: '4px 8px',
                  borderRadius: '4px',
                  fontSize: '12px',
                  fontWeight: '500'
                }}>
                  💰
                </span>
                <Box variant="small">{t('report.svc.legendSavings')}</Box>
              </div>
              
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{
                  backgroundColor: '#cce5ff',
                  color: '#004085',
                  padding: '4px 8px',
                  borderRadius: '4px',
                  fontSize: '12px',
                  fontWeight: '500'
                }}>
                  🧪
                </span>
                <Box variant="small">{t('report.svc.legendTesting')}</Box>
              </div>
              
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{
                  backgroundColor: '#e2d9f3',
                  color: '#5a2d82',
                  padding: '4px 8px',
                  borderRadius: '4px',
                  fontSize: '12px',
                  fontWeight: '500'
                }}>
                  ⚡
                </span>
                <Box variant="small">{t('report.svc.legendPerf')}</Box>
              </div>
            </Grid>
          </Container>
          
          {/* Findings List */}
          {sortedFindings.length === 0 ? (
            <Box textAlign="center" padding={{ vertical: 'l' }}>
              <Box variant="h3" color="text-status-inactive">{t('report.svc.noFindings')}</Box>
              <Box variant="p" color="text-status-inactive">
                {searchText || severityFilter.value !== 'all' || categoryFilter.value !== 'all' || showQuickWins
                  ? t('report.svc.noMatch')
                  : t('report.svc.noneForService')}
              </Box>
            </Box>
          ) : (
            <ColumnLayout columns={2} variant="default" minColumnWidth={300}>
              {sortedFindings.map(finding => {
                const categoryStyle = getCategoryStyle(finding.__categoryMain);
                const severityStyle = getSeverityCardStyle(finding.criticality);
                const impactIndicators = getImpactIndicators(finding);
                const isLHF = isQuickWin(finding);
                
                return (
                  <div
                    key={finding.ruleName}
                    style={{
                      backgroundColor: severityStyle.backgroundColor,
                      borderRadius: '8px',
                      overflow: 'hidden'
                    }}
                  >
                    <style>
                      {`
                        .awsui_main_2qdw9_1rr34_243:not(#\\ ) {
                          display: block !important;
                        }
                      `}
                    </style>
                    <ExpandableSection
                      headerText={
                        <div style={{ 
                          display: 'flex', 
                          alignItems: 'center', 
                          justifyContent: 'space-between',
                          width: '100%',
                          margin: 0,
                          padding: 0
                        }}>
                          <div style={{ display: 'flex', alignItems: 'center', flex: 1 }}>
                            <span style={{ 
                              fontWeight: '500',
                              color: severityStyle.headerTextColor,
                              marginRight: '8px'
                            }}>
                              {finding.ruleName}
                            </span>
                            
                            {/* Low-Hanging Fruit Badge */}
                            {isLHF && (
                              <span style={{
                                backgroundColor: '#d4edda',
                                color: '#155724',
                                padding: '2px 6px',
                                borderRadius: '4px',
                                fontSize: '10px',
                                fontWeight: '600',
                                marginRight: '4px'
                              }}>
                                🍃 {t('report.svc.quickWin')}
                              </span>
                            )}
                            
                            {/* Fix availability. Findings here render as
                                expandable cards rather than table rows, so this
                                sits in the header alongside Quick Win; the
                                Findings page carries the equivalent column. */}
                            {finding.remediation && (
                              <span
                                style={{
                                  backgroundColor: '#d4edda',
                                  color: '#155724',
                                  padding: '2px 6px',
                                  borderRadius: '4px',
                                  fontSize: '10px',
                                  fontWeight: '600',
                                  marginRight: '4px',
                                  whiteSpace: 'nowrap'
                                }}
                                title={t('report.svc.cliTip')}
                              >
                                ⚡ {t('report.svc.cliFixBadge')}
                              </span>
                            )}

                            {/* Impact Indicators */}
                            {impactIndicators.map((indicator, idx) => (
                              <span
                                key={idx}
                                style={{
                                  backgroundColor: indicator.color === 'red' ? '#f8d7da' : 
                                                 indicator.color === 'orange' ? '#fff3cd' :
                                                 indicator.color === 'green' ? '#d4edda' :
                                                 indicator.color === 'blue' ? '#cce5ff' : '#e2d9f3',
                                  color: indicator.color === 'red' ? '#721c24' : 
                                         indicator.color === 'orange' ? '#856404' :
                                         indicator.color === 'green' ? '#155724' :
                                         indicator.color === 'blue' ? '#004085' : '#5a2d82',
                                  padding: '2px 6px',
                                  borderRadius: '4px',
                                  fontSize: '10px',
                                  fontWeight: '500',
                                  marginRight: '4px',
                                  whiteSpace: 'nowrap'
                                }}
                                title={indicator.label}
                              >
                                {indicator.icon}
                              </span>
                            ))}
                          </div>
                          
                          <span style={{
                            backgroundColor: categoryStyle.backgroundColor,
                            color: categoryStyle.color,
                            padding: '4px 8px',
                            borderRadius: '4px',
                            fontSize: '11px',
                            fontWeight: '500',
                            whiteSpace: 'nowrap',
                            flexShrink: 0
                          }}>
                            {categoryStyle.label}
                          </span>
                        </div>
                      }
                      variant="container"
                      expanded={expandedFindings.has(finding.ruleName)}
                      onChange={({ detail }) => {
                        if (detail.expanded) {
                          setExpandedFindings(prev => new Set([...prev, finding.ruleName]));
                        } else {
                          setExpandedFindings(prev => {
                            const newSet = new Set(prev);
                            newSet.delete(finding.ruleName);
                            return newSet;
                          });
                        }
                      }}
                    >
                    <div style={{ color: severityStyle.color }}>
                      <SpaceBetween size="m">
                        <div>
                          <Box variant="awsui-key-label" color={severityStyle.color}>{t('report.svc.description')}</Box>
                          <Box variant="p" color={severityStyle.color}>
                            <div dangerouslySetInnerHTML={renderHtml(finding['^description'] || finding.shortDesc)} />
                          </Box>
                        </div>
                        
                        {finding.__affectedResources && Object.keys(finding.__affectedResources).length > 0 && (
                          <div>
                            <Box variant="awsui-key-label" color={severityStyle.color}>
                              {t('report.svc.affected', { n: countAffectedResources(finding.__affectedResources) })}
                            </Box>
                            <SpaceBetween size="xs">
                              {Object.entries(finding.__affectedResources).map(([region, resources]) => (
                                <div key={region}>
                                  <Box variant="small" fontWeight="bold" color={severityStyle.color}>{region}</Box>
                                  <Box variant="small" color={severityStyle.color} style={{ opacity: 0.8 }}>
                                    {Array.isArray(resources) ? resources.join(', ') : resources}
                                  </Box>
                                </div>
                              ))}
                            </SpaceBetween>
                          </div>
                        )}
                        
                        <RemediationSection finding={finding} />

                        {finding.__links && finding.__links.length > 0 && (
                          <div>
                            <Box variant="awsui-key-label" color={severityStyle.color}>{t('report.svc.docs')}</Box>
                            <SpaceBetween size="xs">
                              {finding.__links.map((link, index) => {
                                // Parse HTML anchor tag to extract href and title
                                const parseLink = (htmlLink) => {
                                  const parser = new DOMParser();
                                  const doc = parser.parseFromString(htmlLink, 'text/html');
                                  const anchor = doc.querySelector('a');
                                  if (anchor) {
                                    const href = anchor.getAttribute('href');
                                    const title = anchor.textContent || anchor.innerText;
                                    
                                    // Extract domain from URL
                                    let domain = '';
                                    try {
                                      const url = new URL(href);
                                      domain = url.hostname;
                                      // Remove 'www.' prefix for cleaner display
                                      if (domain.startsWith('www.')) {
                                        domain = domain.substring(4);
                                      }
                                    } catch (e) {
                                      // If URL parsing fails, don't show domain
                                      domain = '';
                                    }
                                    
                                    return {
                                      href: href,
                                      title: domain ? `(${domain}) ${title}` : title
                                    };
                                  }
                                  // Fallback if not HTML anchor tag
                                  return {
                                    href: htmlLink,
                                    title: t('report.svc.reference', { n: index + 1 })
                                  };
                                };
                                
                                const parsedLink = parseLink(link);
                                
                                return (
                                  <Link 
                                    key={index} 
                                    href={parsedLink.href} 
                                    external
                                    color={severityStyle.color}
                                  >
                                    {parsedLink.title}
                                  </Link>
                                );
                              })}
                            </SpaceBetween>
                          </div>
                        )}
                      </SpaceBetween>
                    </div>
                    </ExpandableSection>
                  </div>
                );
              })}
            </ColumnLayout>
          )}
        </SpaceBetween>
      </Container>
    </SpaceBetween>
  );
};

export default ServiceDetail;