import React, { useState, useEffect } from 'react';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Alert from '@cloudscape-design/components/alert';
import Tabs from '@cloudscape-design/components/tabs';
import Table from '@cloudscape-design/components/table';
import Box from '@cloudscape-design/components/box';
import Badge from '@cloudscape-design/components/badge';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useI18n } from '../i18n/I18nProvider';

/**
 * TrustedAdvisorPage component
 * Displays AWS Trusted Advisor recommendations organized by pillars
 */
const TrustedAdvisorPage = () => {
  const { t } = useI18n();
  const [taData, setTaData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [activeTabId, setActiveTabId] = useState('');

  useEffect(() => {
    loadTAData();
  }, []);

  const loadTAData = async () => {
    try {
      setLoading(true);
      
      // Load TA data from embedded window.__TA_DATA__
      if (typeof window !== 'undefined' && window.__TA_DATA__) {
        const data = window.__TA_DATA__;
        setTaData(data);
        
        // Set first pillar as active tab
        if (data.pillars && Object.keys(data.pillars).length > 0) {
          setActiveTabId(Object.keys(data.pillars)[0]);
        }
        
        setError(null);
      } else {
        throw new Error('TA data not available in embedded data');
      }
    } catch (err) {
      console.error('Error loading TA data:', err);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <Container>
        <StatusIndicator type="loading">{t('report.ta.loading')}</StatusIndicator>
      </Container>
    );
  }

  if (error || (taData && taData.error)) {
    const errorMessage = error || taData?.error || t('report.ta.unknownError');
    
    return (
      <Container
        header={
          <Header variant="h1">
            {t('report.ta.title')}
          </Header>
        }
      >
        <Alert type="warning" header={t('report.ta.unavailable')}>
          <Box variant="p">
            {errorMessage}
          </Box>
          {errorMessage.includes('support level') && (
            <Box variant="p">
              <strong>{t('report.ta.note')}</strong> {t('report.ta.supportPlan')}
            </Box>
          )}
        </Alert>
      </Container>
    );
  }

  if (!taData || !taData.pillars || Object.keys(taData.pillars).length === 0) {
    return (
      <Container
        header={
          <Header variant="h1">
            {t('report.ta.title')}
          </Header>
        }
      >
        <Alert type="info">
          {t('report.ta.noData')}
        </Alert>
      </Container>
    );
  }

  // Create tabs for each pillar
  const failedPillars = Object.entries(taData.pillars)
    .filter(([, pillarData]) => pillarData && pillarData.error)
    .map(([pillarName]) => formatPillarName(pillarName));

  const tabs = Object.entries(taData.pillars).map(([pillarName, pillarData]) => ({
    id: pillarName,
    label: pillarData && pillarData.error ? t('report.ta.notEvaluatedTab', { pillar: formatPillarName(pillarName) }) : formatPillarName(pillarName),
    content: renderPillarContent(pillarName, pillarData)
  }));

  return (
    <SpaceBetween size="l">
      <Container
        header={
          <Header
            variant="h1"
            description={t('report.ta.description')}
            info={
              <Box variant="p">
                <strong>{t('report.ta.note')}</strong> {t('report.ta.apiOnly')}{' '}
                <a href="https://us-east-1.console.aws.amazon.com/trustedadvisor/home?region=us-east-1#/dashboard" target="_blank" rel="noopener noreferrer">
                  {t('report.ta.consoleLink')}
                </a>
              </Box>
            }
          >
            {t('report.ta.title')}
          </Header>
        }
      >
        <SpaceBetween size="m">
          {failedPillars.length > 0 && (
            <Alert type="warning" header={t('report.ta.somePillars')}>
              {t('report.ta.excluded', { pillars: failedPillars.join(', ') })}
            </Alert>
          )}
          {renderSummaryCards()}
        </SpaceBetween>
      </Container>

      <Tabs
        activeTabId={activeTabId}
        onChange={({ detail }) => setActiveTabId(detail.activeTabId)}
        tabs={tabs}
      />
    </SpaceBetween>
  );

  function renderSummaryCards() {
    const totalCounts = { Error: 0, Warning: 0, OK: 0 };
    let totalSavings = 0;

    // Calculate totals across all pillars
    Object.values(taData.pillars).forEach(pillarData => {
      if (pillarData.totals) {
        totalCounts.Error += pillarData.totals.Error || 0;
        totalCounts.Warning += pillarData.totals.Warning || 0;
        totalCounts.OK += pillarData.totals.OK || 0;
      }
      
      // Calculate cost savings from cost optimization pillar
      if (pillarData.rows) {
        pillarData.rows.forEach(row => {
          if (row['Estimated Monthly Savings']) {
            const savings = parseFloat(row['Estimated Monthly Savings'].replace(/[$,]/g, ''));
            if (!isNaN(savings)) {
              totalSavings += savings;
            }
          }
        });
      }
    });

    return (
      <ColumnLayout columns={4} variant="text-grid">
        <div>
          <Box variant="awsui-key-label">{t('report.ta.totalChecked')}</Box>
          <Box variant="h2" color="text-status-info">
            {totalCounts.Error + totalCounts.Warning + totalCounts.OK}
          </Box>
        </div>
        <div>
          <Box variant="awsui-key-label">{t('report.ta.withIssues')}</Box>
          <Box variant="h2" color="text-status-error">
            {totalCounts.Error}
          </Box>
        </div>
        <div>
          <Box variant="awsui-key-label">{t('report.ta.withWarnings')}</Box>
          <Box variant="h2" color="text-status-warning">
            {totalCounts.Warning}
          </Box>
        </div>
        <div>
          <Box variant="awsui-key-label">{t('report.ta.savings')}</Box>
          <Box variant="h2" color="text-status-success">
            ${totalSavings.toFixed(2)}
          </Box>
        </div>
      </ColumnLayout>
    );
  }

  function renderPillarContent(pillarName, pillarData) {
    // A pillar that could not be read must not look like one without findings.
    if (pillarData.error) {
      return (
        <Alert type="warning" header={t('report.ta.notEvaluated', { pillar: formatPillarName(pillarName) })}>
          {pillarData.error}
        </Alert>
      );
    }
    if (!pillarData.rows || pillarData.rows.length === 0) {
      return (
        <Container>
          <Box textAlign="center" color="inherit">
            <b>{t('report.ta.noRecs')}</b>
            <Box padding={{ bottom: 's' }} variant="p" color="inherit">
              {t('report.ta.noPillarRecs', { pillar: formatPillarName(pillarName) })}
            </Box>
          </Box>
        </Container>
      );
    }

    // Create column definitions based on headers
    const columnDefinitions = pillarData.headers.map(header => ({
      id: header,
      header: header,
      cell: item => renderCell(header, item[header]),
      sortingField: header,
      width: getColumnWidth(header)
    }));

    return (
      <Container
        header={
          <Header
            variant="h2"
            counter={`(${pillarData.rows.length})`}
            description={getPillarDescription(pillarName, t)}
          >
            {t('report.ta.pillarRecs', { pillar: formatPillarName(pillarName) })}
          </Header>
        }
      >
        <SpaceBetween size="m">
          {pillarData.totals && renderPillarSummary(pillarData.totals)}
          
          <Table
            columnDefinitions={columnDefinitions}
            items={pillarData.rows}
            loadingText={t('report.ta.loadingRecs')}
            empty={
              <Box textAlign="center" color="inherit">
                <b>{t('report.ta.noRecs')}</b>
                <Box padding={{ bottom: 's' }} variant="p" color="inherit">
                  {t('report.ta.nothingToShow')}
                </Box>
              </Box>
            }
            sortingDisabled={false}
            variant="embedded"
          />
        </SpaceBetween>
      </Container>
    );
  }

  function renderPillarSummary(totals) {
    return (
      <ColumnLayout columns={3} variant="text-grid">
        <div>
          <Badge color="red">{t('report.ta.errors', { n: totals.Error || 0 })}</Badge>
        </div>
        <div>
          <Badge color="grey">{t('report.ta.warnings', { n: totals.Warning || 0 })}</Badge>
        </div>
        <div>
          <Badge color="green">{t('report.ta.ok', { n: totals.OK || 0 })}</Badge>
        </div>
      </ColumnLayout>
    );
  }

  function renderCell(header, value) {
    if (!value) return '-';

    // Handle status badges (contains HTML)
    if (typeof value === 'string' && value.includes('<span class=\'badge')) {
      // Extract status from HTML
      const statusMatch = value.match(/badge-(\w+).*?>(\w+)</);
      if (statusMatch) {
        const [, badgeType, status] = statusMatch;
        const color = badgeType === 'danger' ? 'red' : 
                     badgeType === 'warning' ? 'grey' : 'green';
        
        // Extract the text after the badge
        const textMatch = value.match(/<\/span>\s*(.+?)(?:\s*<i>|$)/);
        const text = textMatch ? textMatch[1] : '';
        
        return (
          <SpaceBetween size="xs" direction="vertical">
            <Badge color={color}>{status}</Badge>
            <Box fontSize="body-s">{text}</Box>
          </SpaceBetween>
        );
      }
    }

    // Handle monetary values
    if (header.includes('Savings') && typeof value === 'string' && value.startsWith('$')) {
      return (
        <Box color="text-status-success" fontWeight="bold">
          {value}
        </Box>
      );
    }

    // Handle percentage values
    if (header.includes('Percent') && typeof value === 'string' && value.includes('%')) {
      return (
        <Box color="text-status-info">
          {value}
        </Box>
      );
    }

    // Handle dates
    if (header.includes('Updated') && typeof value === 'string' && value.includes('UTC')) {
      return (
        <Box fontSize="body-s" color="text-body-secondary">
          {value}
        </Box>
      );
    }

    return value;
  }

  function getColumnWidth(header) {
    switch (header) {
      case 'Services':
        return 120;
      case '# Error':
      case '# Warning':
      case '# OK':
        return 80;
      case 'Last Updated':
        return 180;
      case 'Estimated Monthly Savings':
        return 150;
      case 'Estimated Percent Savings':
        return 120;
      default:
        return undefined;
    }
  }
};

// Helper functions
function formatPillarName(pillarName) {
  return pillarName
    .toLowerCase()
    .split('_')
    .map(word => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

function getPillarDescription(pillarName, t) {
  const descriptions = {
    'COST_OPTIMIZING': t('report.ta.pillar.cost'),
    'SECURITY': t('report.ta.pillar.security'),
    'PERFORMANCE': t('report.ta.pillar.performance'),
    'FAULT_TOLERANCE': t('report.ta.pillar.faultTolerance'),
    'SERVICE_LIMITS': t('report.ta.pillar.serviceLimits'),
    'OPERATIONAL_EXCELLENCE': t('report.ta.pillar.operations')
  };
  
  return descriptions[pillarName] || t('report.ta.pillar.default');
}

export default TrustedAdvisorPage;