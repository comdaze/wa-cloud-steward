import React, { useState } from 'react';
import { useParams } from 'react-router-dom';
import {
  Container,
  Header,
  SpaceBetween,
  Grid,
  Box,
  ColumnLayout,
  Cards,
  Table,
  Badge,
  Link,
  Alert,
  BarChart,
  PieChart,
  Pagination,
  Button,
  ExpandableSection
} from '@cloudscape-design/components';
import EmptyState from './EmptyState';
import RemediationSection from './RemediationSection';
import { renderHtml } from '../utils/htmlDecoder';
import { useI18n } from '../i18n/I18nProvider';

// Summary entries that feed the custom sections on this page rather than recommendation cards
const CUSTOM_PAGE_CHECKS = ['Findings', 'UsageStat', 'FreeTrial', 'Settings', 'FailMeetingCompliances', 'AiProtectionStatus'];

const AI_PROTECTION_CHECKS = {
  AiProtectionDisabled: 'report.gd.ai.enabled',
  AiProtectionNoEventChannel: 'report.gd.ai.events',
  AiProtectionPromptInjectionNotDetected: 'report.gd.ai.guardrail'
};

const AI_STATUS_DISPLAY = {
  1: { color: 'green', labelKey: 'report.gd.status.pass' },
  '-1': { color: 'red', labelKey: 'report.gd.status.action' },
  0: { color: 'grey', labelKey: 'report.gd.status.notEvaluated' }
};

const CRITICALITY_DISPLAY = {
  H: { color: 'red', labelKey: 'report.gd.crit.high', order: 0 },
  M: { color: 'blue', labelKey: 'report.gd.crit.medium', order: 1 },
  L: { color: 'grey', labelKey: 'report.gd.crit.low', order: 2 },
  I: { color: 'grey', labelKey: 'report.gd.crit.info', order: 3 }
};

// __links and __affectedResources may arrive as JSON-encoded strings
function parseMaybeJson(value, fallback) {
  if (typeof value !== 'string') return value || fallback;
  try {
    return JSON.parse(value);
  } catch (e) {
    return fallback;
  }
}

// Protection plan recommendations: every GuardDuty check except the custom-page carriers
function getRecommendations(summary) {
  return Object.entries(summary || {})
    .filter(([checkName, finding]) => !CUSTOM_PAGE_CHECKS.includes(checkName) && finding.__categoryMain !== 'T')
    .map(([checkName, finding]) => ({ checkName, ...finding }))
    .sort((a, b) => (CRITICALITY_DISPLAY[a.criticality]?.order ?? 9) - (CRITICALITY_DISPLAY[b.criticality]?.order ?? 9));
}

function renderRecommendation(finding, t) {
  const criticality = CRITICALITY_DISPLAY[finding.criticality] || CRITICALITY_DISPLAY.I;
  const affected = parseMaybeJson(finding.__affectedResources, {});
  const links = parseMaybeJson(finding.__links, []);
  const tags = [
    finding.downtime !== 0 && (finding.downtime === -1 ? t('report.gd.tag.downtimeMaybe') : t('report.gd.tag.downtime')),
    finding.additionalCost === 1 && t('report.gd.tag.cost'),
    finding.needFullTest === 1 && t('report.gd.tag.testing'),
    finding.slowness !== 0 && (finding.slowness === -1 ? t('report.gd.tag.perfMaybe') : t('report.gd.tag.perf'))
  ].filter(Boolean);

  return (
    <ExpandableSection
      key={finding.checkName}
      variant="container"
      headerText={finding.shortDesc || finding.checkName}
      headerDescription={finding.checkName}
      headerActions={
        <SpaceBetween direction="horizontal" size="xs">
          <Badge color={criticality.color}>{t(criticality.labelKey)}</Badge>
          {tags.map(tag => <Badge key={tag}>{tag}</Badge>)}
        </SpaceBetween>
      }
    >
      <SpaceBetween size="m">
        <div>
          <Box variant="awsui-key-label">{t('report.gd.description')}</Box>
          <div dangerouslySetInnerHTML={renderHtml(finding['^description'] || finding.shortDesc)} />
        </div>
        {Object.keys(affected).length > 0 && (
          <div>
            <Box variant="awsui-key-label">{t('report.gd.affected')}</Box>
            {Object.entries(affected).map(([region, resources]) => (
              <Box key={region} variant="small">
                <strong>{region}:</strong> {Array.isArray(resources) ? resources.join(', ') : String(resources)}
              </Box>
            ))}
          </div>
        )}
        <RemediationSection finding={finding} />
        {links.length > 0 && (
          <div>
            <Box variant="awsui-key-label">{t('report.gd.docs')}</Box>
            {links.map((link, index) => (
              <div key={index} dangerouslySetInnerHTML={renderHtml(link)} />
            ))}
          </div>
        )}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// Helper function to render grouped findings
function renderGroupedFindings(groupedFindings, severityColor, t) {
  return (
    <SpaceBetween direction="vertical" size="m">
      {groupedFindings.map((categoryGroup, categoryIndex) => (
        <Box key={categoryIndex}>
          <Header variant="h3">{categoryGroup.category}</Header>
          <SpaceBetween direction="vertical" size="s">
            {categoryGroup.findingTypes.map((findingType, typeIndex) => (
              <Box key={typeIndex} padding={{ left: 'm' }}>
                <Link external href={findingType.docLink}>
                  {findingType.type}
                </Link>
                <Box margin={{ left: 'm', top: 'xs' }}>
                  {findingType.instances.map((instance, instanceIndex) => (
                    <Box key={instanceIndex} fontSize="body-s" color="text-body-secondary">
                      <span style={{ 
                        color: instance.failResolvedAfterXDays ? '#d13212' : 'inherit',
                        fontStyle: instance.isArchived ? 'italic' : 'normal'
                      }}>
                        {instance.failResolvedAfterXDays && '⚠️ '}
                        {instance.isArchived && '👁️ '}
                        {instance.region}: ({instance.count}), {instance.title} | 
                        <small> ({t('report.gd.daysAgo', { n: instance.days })}), {instance.id}</small>
                      </span>
                    </Box>
                  ))}
                </Box>
              </Box>
            ))}
          </SpaceBetween>
        </Box>
      ))}
    </SpaceBetween>
  );
}

export function GuardDutyDetail({ data }) {
  const { t } = useI18n();
  const [currentPageIndex, setCurrentPageIndex] = useState(1);
  const [visibleCategories, setVisibleCategories] = useState(new Set());
  const pageSize = 10;
  
  if (!data || !data.guardduty) {
    return <EmptyState title={t('report.gd.noData')} />;
  }

  const guardDutyData = data.guardduty;
  
  // Get all available regions
  const availableRegions = Object.keys(guardDutyData.detail || {});
  
  if (availableRegions.length === 0) {
    return <EmptyState title={t('report.gd.noRegions')} />;
  }

  // Process the data for charts and tables (aggregate all regions)
  let processedData;
  try {
    processedData = processAllRegionsGuardDutyData(guardDutyData.detail);
    
    // Initialize visible categories to top 5 on first load
    React.useEffect(() => {
      if (processedData.categoryChart.length > 0 && visibleCategories.size === 0) {
        const top5 = new Set(processedData.categoryChart.slice(0, 5).map(c => c.title));
        setVisibleCategories(top5);
      }
    }, [processedData.categoryChart.length]);
  } catch (error) {
    console.error('Error processing GuardDuty data:', error);
    return <EmptyState title={t('report.gd.error')} description={error.message} />;
  }
  
  const recommendations = getRecommendations(guardDutyData.summary);

  // Helper function to filter category data
  const getFilteredCategoryData = (categoryData, visibleSet) => {
    if (visibleSet.size === 0) {
      return categoryData.slice(0, 5); // Default to top 5 if nothing selected
    }
    return categoryData.filter(item => visibleSet.has(item.title));
  };

  return (
    <Container
      header={
        <Header
          variant="h1"
          description={t('report.gd.pageDesc')}
        >
          {t('report.gd.title', { regions: availableRegions.join(', ') })}
        </Header>
      }
    >
      <SpaceBetween direction="vertical" size="l">
        {/* Severity Summary - Full Width Horizontal Bar */}
        {processedData.severityChart && processedData.severityChart.series && processedData.severityChart.series.length > 0 ? (
          <Grid gridDefinition={[{ colspan: 4 }, { colspan: 4 }, { colspan: 4 }]}>
            <Box textAlign="center" padding="m">
              <Box variant="h1" color="text-status-error">
                {processedData.severityChart.series[0].data[0]}
              </Box>
              <Box variant="h3" color="text-status-error">
                {t('report.gd.sev.high')}
              </Box>
            </Box>
            <Box textAlign="center" padding="m">
              <Box variant="h1" color="text-status-warning">
                {processedData.severityChart.series[0].data[1]}
              </Box>
              <Box variant="h3" color="text-status-warning">
                {t('report.gd.sev.medium')}
              </Box>
            </Box>
            <Box textAlign="center" padding="m">
              <Box variant="h1" color="text-status-info">
                {processedData.severityChart.series[0].data[2]}
              </Box>
              <Box variant="h3" color="text-status-info">
                {t('report.gd.sev.low')}
              </Box>
            </Box>
          </Grid>
        ) : (
          <EmptyState title={t('report.gd.noFindingsData')} />
        )}

        {/* Category Chart - Full Width Section */}
        <Box>
          <Header 
            variant="h2"
            actions={
              processedData.categoryChart && processedData.categoryChart.length > 5 ? (
                <SpaceBetween direction="horizontal" size="xs">
                  <Button 
                    variant="link" 
                    onClick={() => {
                      const allCategories = new Set(processedData.categoryChart.slice(0, 5).map(c => c.title));
                      setVisibleCategories(allCategories);
                    }}
                  >
                    {t('report.gd.top5')}
                  </Button>
                  <Button 
                    variant="link" 
                    onClick={() => {
                      const allCategories = new Set(processedData.categoryChart.map(c => c.title));
                      setVisibleCategories(allCategories);
                    }}
                  >
                    {t('report.gd.showAll')}
                  </Button>
                </SpaceBetween>
              ) : null
            }
          >
            {t('report.gd.byCategory')}
          </Header>
          {processedData.categoryChart && Array.isArray(processedData.categoryChart) && processedData.categoryChart.length > 0 ? (
            <PieChart
              data={getFilteredCategoryData(processedData.categoryChart, visibleCategories)}
              detailPopoverContent={(segment, sum) => [
                { key: t('report.gd.findings'), value: segment.value },
                { key: t('report.gd.percentage'), value: `${((segment.value / sum) * 100).toFixed(1)}%` }
              ]}
              segmentDescription={(segment, sum) =>
                t('report.gd.segment', { title: segment.title, n: segment.value, pct: ((segment.value / sum) * 100).toFixed(1) })
              }
              height={300}
              hideFilter={true}
              legendTitle={t('report.gd.categories')}
            />
          ) : (
            <EmptyState title={t('report.gd.noFindingsData')} />
          )}
        </Box>

        {/* Settings Table */}
        {processedData.settingsTableByRegion && processedData.settingsTableByRegion.length > 0 ? (
          <Table
            columnDefinitions={[
                {
                  id: 'region',
                  header: t('report.gd.col.region'),
                  cell: item => item?.region || t('report.gd.unknown')
                },
                {
                  id: 's3Protection',
                  header: t('report.gd.col.s3'),
                  cell: item => (
                    <span>
                      <Badge color={item?.s3Protection?.enabled ? 'green' : 'red'}>
                        {item?.s3Protection?.enabled ? '✓' : '✗'}
                      </Badge>
                      {' $' + (item?.s3Protection?.usage || 0).toFixed(4)}
                    </span>
                  )
                },
                {
                  id: 'eksProtection',
                  header: t('report.gd.col.eks'),
                  cell: item => (
                    <span>
                      <Badge color={item?.eksProtection?.enabled ? 'green' : 'red'}>
                        {item?.eksProtection?.enabled ? '✓' : '✗'}
                      </Badge>
                      {' $' + (item?.eksProtection?.usage || 0).toFixed(4)}
                    </span>
                  )
                },
                {
                  id: 'extendedThreatDetection',
                  header: t('report.gd.col.etd'),
                  cell: item => (
                    <span>
                      <Badge color={item?.extendedThreatDetection?.enabled ? 'green' : 'red'}>
                        {item?.extendedThreatDetection?.enabled ? '✓' : '✗'}
                      </Badge>
                      {' $' + (item?.extendedThreatDetection?.usage || 0).toFixed(4)}
                    </span>
                  )
                },
                {
                  id: 'runtimeMonitoring',
                  header: t('report.gd.col.runtime'),
                  cell: item => (
                    <span>
                      <Badge color={item?.runtimeMonitoring?.enabled ? 'green' : 'red'}>
                        {item?.runtimeMonitoring?.enabled ? '✓' : '✗'}
                      </Badge>
                      {' $' + (item?.runtimeMonitoring?.usage || 0).toFixed(4)}
                    </span>
                  )
                },
                {
                  id: 'malwareProtection',
                  header: t('report.gd.col.malware'),
                  cell: item => (
                    <span>
                      <Badge color={item?.malwareProtection?.enabled ? 'green' : 'red'}>
                        {item?.malwareProtection?.enabled ? '✓' : '✗'}
                      </Badge>
                      {' $' + (item?.malwareProtection?.usage || 0).toFixed(4)}
                    </span>
                  )
                },
                {
                  id: 'rdsProtection',
                  header: t('report.gd.col.rds'),
                  cell: item => (
                    <span>
                      <Badge color={item?.rdsProtection?.enabled ? 'green' : 'red'}>
                        {item?.rdsProtection?.enabled ? '✓' : '✗'}
                      </Badge>
                      {' $' + (item?.rdsProtection?.usage || 0).toFixed(4)}
                    </span>
                  )
                },
                {
                  id: 'lambdaProtection',
                  header: t('report.gd.col.lambda'),
                  cell: item => (
                    <span>
                      <Badge color={item?.lambdaProtection?.enabled ? 'green' : 'red'}>
                        {item?.lambdaProtection?.enabled ? '✓' : '✗'}
                      </Badge>
                      {' $' + (item?.lambdaProtection?.usage || 0).toFixed(4)}
                    </span>
                  )
                },
                {
                  id: 'total',
                  header: t('report.gd.col.total'),
                  cell: item => <strong>${(item?.total || 0).toFixed(4)}</strong>
                }
              ]}
              items={processedData.settingsTableByRegion}
              loadingText={t('report.gd.loadingSettings')}
              empty={<EmptyState title={t('report.gd.noSettings')} />}
              header={
                <Header
                  variant="h2"
                  counter={`(${processedData.settingsTableByRegion.length})`}
                  description={t('report.gd.settingsDesc')}
                >
                  {t('report.gd.settings')}
                </Header>
              }
            />
          ) : (
            <Box>
              <Header variant="h2">{t('report.gd.settings')}</Header>
              <EmptyState title={t('report.gd.noSettings')} />
            </Box>
          )}

        {/* AI Protection status, including passing checks (the summary only carries failures) */}
        {processedData.aiProtectionRows.length > 0 && (
          <Table
            columnDefinitions={[
              { id: 'region', header: t('report.gd.col.region'), cell: item => item.region },
              { id: 'check', header: t('report.gd.col.check'), cell: item => t(item.check) },
              {
                id: 'status',
                header: t('report.gd.col.statusCol'),
                cell: item => {
                  const display = AI_STATUS_DISPLAY[item.result] || AI_STATUS_DISPLAY[0];
                  return <Badge color={display.color}>{t(display.labelKey)}</Badge>;
                }
              },
              { id: 'detail', header: t('report.gd.col.detail'), cell: item => item.detail }
            ]}
            items={processedData.aiProtectionRows}
            variant="container"
            wrapLines
            header={
              <Header
                variant="h2"
                counter={`(${processedData.aiProtectionRows.length})`}
                description={t('report.gd.aiDesc')}
              >
                {t('report.gd.aiTitle')}
              </Header>
            }
          />
        )}

        {/* Protection plan recommendations, so GuardDuty checks are not lost on this custom page */}
        {recommendations.length > 0 && (
          <SpaceBetween size="s">
            <Header
              variant="h2"
              counter={`(${recommendations.length})`}
              description={t('report.gd.recsDesc')}
            >
              {t('report.gd.recs')}
            </Header>
            {recommendations.map(item => renderRecommendation(item, t))}
          </SpaceBetween>
        )}

        {/* Findings Sections - Split by Severity */}
        <Box>
          <Header variant="h1">{t('report.gd.allFindings')}</Header>
          
          {/* High Severity Findings */}
          {processedData.groupedFindings && processedData.groupedFindings.High && processedData.groupedFindings.High.length > 0 && (
            <Box margin={{ bottom: 'l' }}>
              <Header variant="h2" description={t('report.gd.findingTypes', { n: processedData.groupedFindings.High.length })}>
                {t('report.gd.sev.high')}
              </Header>
              {renderGroupedFindings(processedData.groupedFindings.High, 'red', t)}
            </Box>
          )}
          
          {/* Medium Severity Findings */}
          {processedData.groupedFindings && processedData.groupedFindings.Medium && processedData.groupedFindings.Medium.length > 0 && (
            <Box margin={{ bottom: 'l' }}>
              <Header variant="h2" description={t('report.gd.findingTypes', { n: processedData.groupedFindings.Medium.length })}>
                {t('report.gd.sev.medium')}
              </Header>
              {renderGroupedFindings(processedData.groupedFindings.Medium, 'orange', t)}
            </Box>
          )}
          
          {/* Low Severity Findings */}
          {processedData.groupedFindings && processedData.groupedFindings.Low && processedData.groupedFindings.Low.length > 0 && (
            <Box margin={{ bottom: 'l' }}>
              <Header variant="h2" description={t('report.gd.findingTypes', { n: processedData.groupedFindings.Low.length })}>
                {t('report.gd.sev.low')}
              </Header>
              {renderGroupedFindings(processedData.groupedFindings.Low, 'blue', t)}
            </Box>
          )}
          
          {(!processedData.groupedFindings || 
            (processedData.groupedFindings.High.length === 0 && 
             processedData.groupedFindings.Medium.length === 0 && 
             processedData.groupedFindings.Low.length === 0)) && (
            <EmptyState title={t('report.gd.noSecurity')} />
          )}
        </Box>

        {/* Compliance Alert */}
        {processedData.hasUnresolvedFindings && (
          <Alert
            statusIconAriaLabel={t('report.gd.warning')}
            type="warning"
            header={t('report.gd.unresolved')}
          >
            {t('report.gd.unresolvedBody')}
          </Alert>
        )}
      </SpaceBetween>
    </Container>
  );
}

// Helper function to process GuardDuty data from all regions
function processAllRegionsGuardDutyData(allRegionsData) {
  const result = {
    severityChart: { series: [], categories: ['High', 'Medium', 'Low'] },
    categoryChart: [],
    settingsTable: [],
    settingsTableByRegion: [],
    findingsTable: [],
    groupedFindings: { High: [], Medium: [], Low: [] },
    aiProtectionRows: [],
    hasUnresolvedFindings: false
  };

  // Validate input
  if (!allRegionsData || typeof allRegionsData !== 'object') {
    console.warn('Invalid allRegionsData provided to processAllRegionsGuardDutyData');
    return result;
  }

  const severityCountsByRegion = {};
  const categoryCounts = {};
  const findingsByCategory = { High: {}, Medium: {}, Low: {} };

  // Process each region
  Object.entries(allRegionsData).forEach(([region, regionData]) => {
    // Get the first detector in the region
    const detectorId = Object.keys(regionData)[0];
    const detector = regionData[detectorId];

    if (!detector) return;

    // Initialize region severity counts
    severityCountsByRegion[region] = { High: 0, Medium: 0, Low: 0 };

    // AI Protection coverage for this region
    const aiStatus = detector.AiProtectionStatus?.value || {};
    Object.entries(AI_PROTECTION_CHECKS).forEach(([key, label]) => {
      if (!Array.isArray(aiStatus[key])) return;
      const [checkResult, detail] = aiStatus[key];
      result.aiProtectionRows.push({ region, check: label, result: checkResult, detail: String(detail ?? '') });
    });

    // Process Settings for this region
    if (detector.Settings?.value) {
      const settings = detector.Settings.value.Settings;
      const usageData = detector.UsageStat?.value || [];
      const freeTrialData = detector.FreeTrial?.value || {};

      // Create usage lookup
      const usageLookup = {};
      usageData.forEach(usage => {
        usageLookup[usage.DataSource] = parseFloat(usage.Total.Amount);
      });

          // Create region settings row (AWS Console Protection Plans style)
      try {
        const regionSettings = {
          region: region,
          s3Protection: {
            enabled: settings?.S3Logs?.Status === 'ENABLED',
            usage: usageLookup['S3_LOGS'] || 0
          },
          eksProtection: {
            enabled: settings?.Kubernetes?.AuditLogs?.Status === 'ENABLED',
            usage: usageLookup['KUBERNETES_AUDIT_LOGS'] || 0
          },
          extendedThreatDetection: {
            // Maps to DNS Logs and CloudTrail (core threat detection)
            enabled: settings?.DNSLogs?.Status === 'ENABLED' || settings?.CloudTrail?.Status === 'ENABLED',
            usage: (usageLookup['DNS_LOGS'] || 0) + (usageLookup['CLOUD_TRAIL'] || 0)
          },
          runtimeMonitoring: {
            // Maps to VPC Flow Logs (network runtime monitoring)
            enabled: settings?.FlowLogs?.Status === 'ENABLED',
            usage: usageLookup['FLOW_LOGS'] || 0
          },
          malwareProtection: {
            enabled: settings?.MalwareProtection?.ScanEc2InstanceWithFindings?.EbsVolumes?.Status === 'ENABLED',
            usage: usageLookup['EC2_MALWARE_SCAN'] || 0
          },
          rdsProtection: {
            // RDS Protection (if available in settings)
            enabled: settings?.RdsLoginEvents?.Status === 'ENABLED',
            usage: usageLookup['RDS_LOGIN_EVENTS'] || 0
          },
          lambdaProtection: {
            // Lambda Protection (if available in settings)
            enabled: settings?.LambdaNetworkLogs?.Status === 'ENABLED',
            usage: usageLookup['LAMBDA_NETWORK_LOGS'] || 0
          },
          total: Object.values(usageLookup).reduce((sum, val) => sum + val, 0)
        };
        
        result.settingsTableByRegion.push(regionSettings);
      } catch (error) {
        console.warn('Error processing settings for region', region, error);
      }
    }

    // Process Findings for this region
    if (detector.Findings?.value) {
      const findings = detector.Findings.value;

      // Process each severity level
      Object.entries(findings).forEach(([severityCode, severityFindings]) => {
        const severityName = getSeverityName(severityCode);
        
        Object.entries(severityFindings).forEach(([findingType, findingData]) => {
          const category = getFindingCategory(findingType);
          
          // Initialize category in findings structure
          if (!findingsByCategory[severityName][category]) {
            findingsByCategory[severityName][category] = {};
          }
          if (!findingsByCategory[severityName][category][findingType]) {
            findingsByCategory[severityName][category][findingType] = {
              type: findingType,
              docLink: findingData.__,
              instances: []
            };
          }
          
          findingData.res_.forEach(finding => {
            // Add to grouped findings
            findingsByCategory[severityName][category][findingType].instances.push({
              id: finding.Id,
              count: finding.Count,
              title: finding.Title,
              region: finding.region,
              days: finding.days,
              failResolvedAfterXDays: finding.failResolvedAfterXDays,
              isArchived: finding.isArchived
            });

            // Count for charts
            severityCountsByRegion[region][severityName]++;
            categoryCounts[category] = (categoryCounts[category] || 0) + 1;

            // Check for unresolved findings
            if (finding.failResolvedAfterXDays) {
              result.hasUnresolvedFindings = true;
            }
          });
        });
      });
    }
  });

  // Create severity chart data (stacked by region)
  const regions = Object.keys(severityCountsByRegion);
  
  if (regions.length > 0) {
    // Create a single series with total counts across all regions
    const totalCounts = { High: 0, Medium: 0, Low: 0 };
    regions.forEach(region => {
      totalCounts.High += severityCountsByRegion[region]?.High || 0;
      totalCounts.Medium += severityCountsByRegion[region]?.Medium || 0;
      totalCounts.Low += severityCountsByRegion[region]?.Low || 0;
    });
    
    result.severityChart = {
      series: [{
        data: [totalCounts.High, totalCounts.Medium, totalCounts.Low]
      }],
      categories: ['High', 'Medium', 'Low']
    };
  } else {
    result.severityChart = {
      series: [],
      categories: ['High', 'Medium', 'Low']
    };
  }

  // Create category chart data (sorted by count, top 10)
  const sortedCategories = Object.entries(categoryCounts)
    .sort(([,a], [,b]) => b - a)
    .slice(0, 10);
  
  result.categoryChart = sortedCategories.map(([category, count]) => ({
    title: category,
    value: count
  }));

  // Convert grouped findings to array format
  ['High', 'Medium', 'Low'].forEach(severity => {
    result.groupedFindings[severity] = Object.entries(findingsByCategory[severity]).map(([category, findingTypes]) => ({
      category,
      findingTypes: Object.values(findingTypes)
    }));
  });

  return result;
}

// Helper functions
function getNestedValue(obj, path) {
  return path.split('.').reduce((current, key) => current?.[key], obj);
}

function getSeverityName(code) {
  const mapping = { '8': 'High', '5': 'Medium', '2': 'Low' };
  return mapping[code] || 'Unknown';
}

function getSeverityColor(severity) {
  const colors = { 'High': 'red', 'Medium': 'orange', 'Low': 'blue' };
  return colors[severity] || 'grey';
}

function getFindingCategory(findingType) {
  // Extract category from finding type (e.g., "Discovery:IAMUser/AnomalousBehavior" -> "IAMUser")
  const parts = findingType.split(':');
  if (parts.length > 1) {
    const secondPart = parts[1].split('/')[0];
    return secondPart;
  }
  return 'Other';
}

export default GuardDutyDetail;