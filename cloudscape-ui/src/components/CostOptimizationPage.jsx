import React, { useState, useEffect } from 'react';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Badge from '@cloudscape-design/components/badge';
import Button from '@cloudscape-design/components/button';
import Tabs from '@cloudscape-design/components/tabs';
import ExecutiveDashboard from './ExecutiveDashboard';
import { useI18n } from '../i18n/I18nProvider';

/**
 * KPI Card component for displaying cost optimization metrics
 */
const CostKPICard = ({ title, value, subtitle, variant = 'default', icon, onClick, clickable = false }) => {
  const content = (
    <SpaceBetween size="xs">
      <Box variant="awsui-key-label">{title}</Box>
      <Box 
        fontSize="display-l" 
        fontWeight="bold" 
        variant={variant}
      >
        {icon && <span style={{ marginRight: '8px' }}>{icon}</span>}
        {value}
      </Box>
      {subtitle && (
        <Box fontSize="body-s" color="text-body-secondary">
          {subtitle}
        </Box>
      )}
    </SpaceBetween>
  );
  
  if (clickable) {
    return (
      <Container>
        <div 
          onClick={onClick}
          style={{ cursor: 'pointer' }}
          role="button"
          tabIndex={0}
          onKeyPress={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              onClick();
            }
          }}
        >
          {content}
        </div>
      </Container>
    );
  }
  
  return <Container>{content}</Container>;
};

/**
 * CostOptimizationPage component
 * Main page for displaying AWS cost optimization recommendations
 */
const CostOptimizationPage = ({ data }) => {
  const { t } = useI18n();
  const [cohData, setCohData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [activeTabId, setActiveTabId] = useState('executive');

  useEffect(() => {
    loadCOHData();
  }, [data]);

  const loadCOHData = async () => {
    try {
      setLoading(true);
      
      // Load COH data from the data prop (customPage_coh)
      const cohApiData = data?.customPage_coh;
      
      if (cohApiData && cohApiData.executive_summary) {
        // Transform the API data to match the expected format
        const transformedData = {
          executive_summary: cohApiData.executive_summary,
          recommendations: cohApiData.recommendations || [],
          error_messages: cohApiData.error_messages || [],
          data_collection_time: cohApiData.data_collection_time,
          // Add key_metrics for the UI
          key_metrics: {
            total_monthly_savings: cohApiData.executive_summary?.total_monthly_savings || 0,
            total_annual_savings: cohApiData.executive_summary?.total_annual_savings || 0,
            total_recommendations: cohApiData.executive_summary?.total_recommendations || 0,
            high_priority_count: cohApiData.executive_summary?.high_priority_count || 0,
            quick_wins_count: (cohApiData.recommendations || []).filter(r => 
              r.implementation_effort === 'low' && (r.monthly_savings || 0) > 0
            ).length
          }
        };
        
        setCohData(transformedData);
        setError(null);
      } else {
        throw new Error(t('report.coh.dataUnavailable'));
      }
    } catch (err) {
      console.error('Error loading COH data:', err);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleExport = (format) => {
    // In a real implementation, this would trigger the export functionality
    console.log(`Exporting executive report in ${format} format`);
    
    // Mock export functionality
    const exportData = {
      timestamp: new Date().toISOString(),
      format: format,
      data: cohData
    };
    
    // For now, just log the export action
    alert(`Executive report export in ${format.toUpperCase()} format initiated. Check console for details.`);
    console.log('Export data:', exportData);
  };

  const handleDrillDown = (metricType) => {
    // In a real implementation, this would navigate to detailed views
    console.log(`Drilling down into ${metricType} details`);
    
    // For now, switch to the appropriate tab based on metric type
    if (metricType.includes('recommendation') || metricType.includes('priority')) {
      setActiveTabId('recommendations');
    } else if (metricType.includes('analytics') || metricType.includes('service')) {
      setActiveTabId('analytics');
    } else if (metricType === 'quick-wins') {
      // Navigate to recommendations tab for quick wins
      setActiveTabId('recommendations');
    } else {
      setActiveTabId('overview');
    }
  };

  if (loading) {
    return (
      <Container>
        <StatusIndicator type="loading">{t('report.coh.loading')}</StatusIndicator>
      </Container>
    );
  }

  if (error || (cohData && cohData.error)) {
    const errorMessage = error || cohData?.error || t('report.ta.unknownError');
    
    return (
      <Container
        header={
          <Header variant="h1">
            {t('report.custom.coh')}
          </Header>
        }
      >
        <Alert type="warning" header={t('report.coh.unavailable')}>
          <Box variant="p">
            {errorMessage}
          </Box>
          <Box variant="p">
            <strong>{t('report.coh.causes')}</strong>
          </Box>
          <ul>
            <li>{t('report.coh.cause1')}</li>
            <li>{t('report.coh.cause2')}</li>
            <li>{t('report.coh.cause3')}</li>
          </ul>
          <Box variant="p">
            {t('report.coh.checkConfig')}
          </Box>
        </Alert>
      </Container>
    );
  }

  if (!cohData || !cohData.executive_summary) {
    return (
      <Container
        header={
          <Header variant="h1">
            {t('report.custom.coh')}
          </Header>
        }
      >
        <Alert type="info">
          {t('report.coh.noData')}
        </Alert>
      </Container>
    );
  }

  const tabs = [
    {
      id: 'executive',
      label: t('report.coh.tabExecutive'),
      content: renderExecutiveDashboardTab()
    },
    {
      id: 'overview',
      label: t('report.coh.tabOverview'),
      content: renderOverviewTab()
    },
    {
      id: 'recommendations',
      label: t('report.coh.tabRecs'),
      content: renderRecommendationsTab()
    },
    {
      id: 'analytics',
      label: t('report.coh.tabAnalytics'),
      content: renderAnalyticsTab()
    }
  ];

  return (
    <SpaceBetween size="l">
      <Container
        header={
          <Header
            variant="h1"
            description={
              <Box>
                {t('report.coh.description')}{' '}
                <a 
                  href="https://github.com/aws-samples/service-screener-v2/tree/main/utils/CustomPage/Pages/COH/README.md" 
                  target="_blank" 
                  rel="noopener noreferrer"
                  style={{ color: '#0073bb', textDecoration: 'underline' }}
                >
                  {t('report.coh.setupGuide')}
                </a>
              </Box>
            }
          >
            <SpaceBetween size="xs" direction="horizontal" alignItems="center">
              {t('report.custom.coh')}
              <Badge color="red">{t('report.coh.experimental')}</Badge>
            </SpaceBetween>
          </Header>
        }
      >
        {renderExecutiveSummary()}
      </Container>

      <Tabs
        activeTabId={activeTabId}
        onChange={({ detail }) => setActiveTabId(detail.activeTabId)}
        tabs={tabs}
      />
    </SpaceBetween>
  );

  function renderExecutiveDashboardTab() {
    return (
      <ExecutiveDashboard
        cohData={cohData}
        onExport={handleExport}
        onDrillDown={handleDrillDown}
      />
    );
  }

  function renderExecutiveSummary() {
    const summary = cohData.executive_summary;
    const keyMetrics = cohData.key_metrics || {};
    
    return (
      <SpaceBetween size="m">
        <Header variant="h2">{t('report.coh.execSummary')}</Header>
        
        <ColumnLayout columns={4} variant="text-grid">
          <CostKPICard
            title={t('report.coh.monthlyPotential')}
            value={`$${keyMetrics.total_monthly_savings?.toLocaleString() || '0'}`}
            subtitle={t('report.coh.perYear', { amount: '$' + (keyMetrics.total_annual_savings?.toLocaleString() || '0') })}
            variant="h2"
            icon="💰"
          />
          
          <CostKPICard
            title={t('report.coh.totalRecs')}
            value={keyMetrics.total_recommendations || 0}
            subtitle={t('report.coh.opportunities')}
            variant="h2"
            icon="💡"
          />
          
          <CostKPICard
            title={t('report.coh.highPriorityActions')}
            value={keyMetrics.high_priority_count || 0}
            subtitle={t('report.coh.immediate')}
            variant="h2"
            icon="⚠️"
          />
          
          <CostKPICard
            title={t('report.coh.quickWins')}
            value={keyMetrics.quick_wins_count || 0}
            subtitle={t('report.coh.lowEffort')}
            variant="h2"
            icon="🚀"
          />
        </ColumnLayout>

        <ColumnLayout columns={1} variant="text-grid">
          <div>
            <Box variant="awsui-key-label">{t('report.coh.lastUpdated')}</Box>
            <Box fontSize="body-m" color="text-body-secondary">
              {summary.data_freshness ? new Date(summary.data_freshness).toLocaleString() : t('report.gd.unknown')}
            </Box>
          </div>
        </ColumnLayout>
      </SpaceBetween>
    );
  }

  function renderOverviewTab() {
    return (
      <SpaceBetween size="l">
        <Container
          header={
            <Header variant="h2">
              {t('report.coh.roadmap')}
            </Header>
          }
        >
          {renderImplementationRoadmap()}
        </Container>

        <Container
          header={
            <Header variant="h2">
              {t('report.coh.topOpps')}
            </Header>
          }
        >
          {renderTopOpportunities()}
        </Container>
      </SpaceBetween>
    );
  }

  function renderRecommendationsTab() {
    const recommendations = cohData.recommendations || [];
    
    if (recommendations.length === 0) {
      return (
        <Container
          header={
            <Header variant="h2">
              {t('report.coh.recsTitle')}
            </Header>
          }
        >
          <Alert type="info">
            {t('report.coh.noRecs')}
          </Alert>
        </Container>
      );
    }

    return (
      <SpaceBetween size="l">
        <Container
          header={
            <Header variant="h2">
              {t('report.coh.recsTitle')}
            </Header>
          }
        >
          <Alert type="info" header={t('report.coh.viewAll')}>
            {t('report.coh.viewAllBody')}{' '}
            <a 
              href="https://us-east-1.console.aws.amazon.com/costmanagement/home#/cost-optimization-hub/so" 
              target="_blank" 
              rel="noopener noreferrer"
              style={{ color: '#0073bb', textDecoration: 'underline' }}
            >
              {t('report.coh.hubConsole')}
            </a>
            . {t('report.coh.hubNote')}
          </Alert>
        </Container>

        <Container
          header={
            <Header 
              variant="h2"
              counter={`(${recommendations.length})`}
              description={t('report.coh.recsDesc')}
            >
              {t('report.coh.recsTitle')}
            </Header>
          }
        >
          <SpaceBetween size="m">
          {recommendations.map((rec, index) => (
            <Container key={index}>
              <SpaceBetween size="s">
                <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                  <Header variant="h3">
                    {rec.title || t('report.coh.defaultTitle')}
                  </Header>
                  <Badge 
                    color={rec.priority_level === 'high' ? 'red' : rec.priority_level === 'medium' ? 'blue' : 'green'}
                  >
                    {t('report.coh.priorityBadge', { level: (rec.priority_level || 'medium').toUpperCase() })}
                  </Badge>
                  <Badge 
                    color={rec.implementation_effort === 'low' ? 'green' : rec.implementation_effort === 'medium' ? 'blue' : 'red'}
                  >
                    {t('report.coh.effortBadge', { level: (rec.implementation_effort || 'medium').toUpperCase() })}
                  </Badge>
                </SpaceBetween>
                
                <Box variant="p">
                  {rec.description || rec.actionType || t('report.coh.optimization', { type: rec.resourceType || t('report.coh.resource'), current: rec.currentResourceSummary || t('report.coh.reviewCurrent'), recommended: rec.recommendedResourceSummary || t('report.coh.applyRecommended') })}
                </Box>
                
                {/* Top Recommended Action and Resource Summary */}
                {(rec.topRecommendedAction || rec.recommendedResourceSummary) && (
                  <div>
                    <Box variant="awsui-key-label" margin={{ bottom: 'xs' }}>
                      {t('report.coh.recDetails')}
                    </Box>
                    <ColumnLayout columns={2} variant="text-grid">
                      <div>
                        <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.topAction')}</Box>
                        <Box fontSize="body-s" fontWeight="bold" color="text-status-info">
                          {rec.topRecommendedAction || rec.top_recommended_action || t('report.coh.optimizeConfig')}
                        </Box>
                      </div>
                      <div>
                        <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.recResource')}</Box>
                        <Box fontSize="body-s" color="text-status-success">
                          {rec.recommendedResourceSummary || rec.recommended_resource_summary || t('report.coh.reviewOptimize')}
                        </Box>
                      </div>
                    </ColumnLayout>
                  </div>
                )}
                
                <ColumnLayout columns={4} variant="text-grid">
                  <div>
                    <Box variant="awsui-key-label">{t('report.coh.monthlySavings')}</Box>
                    <Box fontSize="heading-l" fontWeight="bold" color="text-status-success">
                      ${(rec.estimatedMonthlySavings || rec.monthly_savings || 0).toLocaleString()}
                    </Box>
                  </div>
                  <div>
                    <Box variant="awsui-key-label">{t('report.coh.annualSavings')}</Box>
                    <Box fontSize="heading-l" fontWeight="bold" color="text-status-success">
                      ${(rec.annual_savings || (rec.estimatedMonthlySavings || rec.monthly_savings || 0) * 12).toLocaleString()}
                    </Box>
                  </div>
                  <div>
                    <Box variant="awsui-key-label">{t('report.coh.savingsPct')}</Box>
                    <Box fontSize="heading-l" fontWeight="bold" color="text-status-success">
                      {rec.estimatedSavingsPercentage || rec.estimated_savings_percentage || '0'}%
                    </Box>
                  </div>
                  <div>
                    <Box variant="awsui-key-label">{t('report.coh.effort')}</Box>
                    <Badge 
                      color={rec.implementationEffort === 'LOW' || rec.implementationEffort === 'VERY_LOW' || rec.implementation_effort === 'Low' ? 'green' : 
                             rec.implementationEffort === 'MEDIUM' || rec.implementation_effort === 'Medium' ? 'blue' : 'red'}
                    >
                      {rec.implementationEffort || rec.implementation_effort || 'MEDIUM'}
                    </Badge>
                  </div>
                </ColumnLayout>

                {/* Resource Information */}
                <div>
                  <Box variant="awsui-key-label" margin={{ bottom: 'xs' }}>
                    {t('report.coh.resourceDetails')}
                  </Box>
                  <ColumnLayout columns={3} variant="text-grid">
                    <div>
                      <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.resourceType')}</Box>
                      <Box fontSize="body-s" fontWeight="bold">
                        {rec.resourceType || rec.resource_type || (rec.resources && rec.resources[0]?.resourceType) || (rec.affected_resources && rec.affected_resources[0]?.type) || t('report.coh.notSpecified')}
                      </Box>
                    </div>
                    <div>
                      <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.resourceId')}</Box>
                      <Box fontSize="body-s" fontWeight="bold">
                        {rec.resourceId || rec.resource_id || (rec.resources && rec.resources[0]?.resourceId) || (rec.affected_resources && rec.affected_resources[0]?.id) || t('report.coh.notSpecified')}
                      </Box>
                    </div>
                    <div>
                      <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.region')}</Box>
                      <Box fontSize="body-s">
                        {rec.region || rec._region || (rec.resources && rec.resources[0]?.region) || (rec.affected_resources && rec.affected_resources[0]?.region) || t('report.coh.notSpecified')}
                      </Box>
                    </div>
                  </ColumnLayout>
                </div>

                {/* Current vs Recommended Configuration */}
                {(rec.currentResourceSummary || rec.recommendedResourceSummary || rec.current_resource_summary || rec.recommended_resource_summary) && (
                  <div>
                    <Box variant="awsui-key-label" margin={{ bottom: 'xs' }}>
                      {t('report.coh.configChanges')}
                    </Box>
                    <ColumnLayout columns={2} variant="text-grid">
                      <div>
                        <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.current')}</Box>
                        <Box fontSize="body-s" color="text-body-secondary">
                          {rec.currentResourceSummary || rec.current_resource_summary || rec.current_configuration || t('report.coh.currentConfig')}
                        </Box>
                      </div>
                      <div>
                        <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.recommended')}</Box>
                        <Box fontSize="body-s" color="text-status-success">
                          {rec.recommendedResourceSummary || rec.recommended_resource_summary || rec.recommended_configuration || t('report.coh.recommendedConfig')}
                        </Box>
                      </div>
                    </ColumnLayout>
                  </div>
                )}

                {/* Implementation Details */}
                {(rec.is_resource_restart_needed || rec.is_rollback_possible) && (
                  <div>
                    <Box variant="awsui-key-label" margin={{ bottom: 'xs' }}>
                      {t('report.coh.implDetails')}
                    </Box>
                    <ColumnLayout columns={2} variant="text-grid">
                      {rec.is_resource_restart_needed !== undefined && (
                        <div>
                          <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.restart')}</Box>
                          <Badge color={rec.is_resource_restart_needed === 'Yes' ? 'red' : 'green'}>
                            {rec.is_resource_restart_needed || 'No'}
                          </Badge>
                        </div>
                      )}
                      {rec.is_rollback_possible !== undefined && (
                        <div>
                          <Box variant="awsui-key-label" fontSize="body-s">{t('report.coh.rollback')}</Box>
                          <Badge color={rec.is_rollback_possible === 'Yes' ? 'green' : 'red'}>
                            {rec.is_rollback_possible || 'No'}
                          </Badge>
                        </div>
                      )}
                    </ColumnLayout>
                  </div>
                )}

              </SpaceBetween>
            </Container>
          ))}
        </SpaceBetween>
      </Container>
      </SpaceBetween>
    );
  }

  function renderAnalyticsTab() {
    const recommendations = cohData.recommendations || [];
    const keyMetrics = cohData.key_metrics || {};
    
    // Calculate analytics data from recommendations
    const serviceBreakdown = {};
    const priorityBreakdown = { high: 0, medium: 0, low: 0 };
    const effortBreakdown = { low: 0, medium: 0, high: 0 };
    let totalSavings = 0;

    recommendations.forEach(rec => {
      // Service breakdown
      const service = rec.service || 'other';
      if (!serviceBreakdown[service]) {
        serviceBreakdown[service] = { count: 0, savings: 0 };
      }
      serviceBreakdown[service].count += 1;
      serviceBreakdown[service].savings += rec.monthly_savings || 0;
      
      // Priority breakdown
      const priority = rec.priority_level || 'medium';
      priorityBreakdown[priority] = (priorityBreakdown[priority] || 0) + 1;
      
      // Effort breakdown
      const effort = rec.implementation_effort || 'medium';
      effortBreakdown[effort] = (effortBreakdown[effort] || 0) + 1;
      
      totalSavings += rec.monthly_savings || 0;
    });

    return (
      <SpaceBetween size="l">
        <Container
          header={
            <Header variant="h2">
              {t('report.coh.analytics')}
            </Header>
          }
        >
          <Alert type="info" header={t('report.coh.analyticsOverview')}>
            {t('report.coh.analyticsBody', { n: recommendations.length, amount: '$' + totalSavings.toLocaleString() })}
          </Alert>
        </Container>

        <ColumnLayout columns={2} variant="default">
          {/* Service Breakdown */}
          <Container
            header={
              <Header variant="h3">
                {t('report.coh.byService')}
              </Header>
            }
          >
            <SpaceBetween size="s">
              {Object.entries(serviceBreakdown)
                .sort(([,a], [,b]) => b.savings - a.savings)
                .map(([service, data]) => (
                <div key={service}>
                  <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                    <Box fontSize="body-m" fontWeight="bold">
                      {service.toUpperCase()}
                    </Box>
                    <div style={{ flex: 1 }}>
                      <Box fontSize="body-s" color="text-body-secondary">
                        {t('report.coh.serviceLine', { n: data.count, amount: '$' + data.savings.toLocaleString() })}
                      </Box>
                    </div>
                  </SpaceBetween>
                  <div style={{ 
                    width: '100%', 
                    height: '8px', 
                    backgroundColor: '#e9ecef', 
                    borderRadius: '4px',
                    marginTop: '4px'
                  }}>
                    <div style={{
                      width: `${totalSavings > 0 ? (data.savings / totalSavings) * 100 : 0}%`,
                      height: '100%',
                      backgroundColor: '#0073bb',
                      borderRadius: '4px'
                    }} />
                  </div>
                </div>
              ))}
            </SpaceBetween>
          </Container>

          {/* Priority Distribution */}
          <Container
            header={
              <Header variant="h3">
                {t('report.coh.priorityDist')}
              </Header>
            }
          >
            <SpaceBetween size="s">
              {Object.entries(priorityBreakdown).map(([priority, count]) => {
                const percentage = recommendations.length > 0 ? (count / recommendations.length) * 100 : 0;
                const color = priority === 'high' ? '#d13212' : priority === 'medium' ? '#0073bb' : '#037f0c';
                
                return (
                  <div key={priority}>
                    <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                      <Box fontSize="body-m">
                        {t('report.coh.priorityLabel.' + priority, { level: priority })}
                      </Box>
                      <Box fontSize="body-s" color="text-body-secondary">
                        {count} ({percentage.toFixed(1)}%)
                      </Box>
                    </SpaceBetween>
                    <div style={{ 
                      width: '100%', 
                      height: '8px', 
                      backgroundColor: '#e9ecef', 
                      borderRadius: '4px',
                      marginTop: '4px'
                    }}>
                      <div style={{
                        width: `${percentage}%`,
                        height: '100%',
                        backgroundColor: color,
                        borderRadius: '4px'
                      }} />
                    </div>
                  </div>
                );
              })}
            </SpaceBetween>
          </Container>
        </ColumnLayout>

        {/* Implementation Effort Analysis */}
        <Container
          header={
            <Header variant="h3">
              {t('report.coh.effortAnalysis')}
            </Header>
          }
        >
          <ColumnLayout columns={3} variant="text-grid">
            {Object.entries(effortBreakdown).map(([effort, count]) => {
              const percentage = recommendations.length > 0 ? (count / recommendations.length) * 100 : 0;
              const color = effort === 'low' ? 'text-status-success' : effort === 'medium' ? 'text-status-info' : 'text-status-error';
              const icon = effort === 'low' ? '🟢' : effort === 'medium' ? '🟡' : '🔴';
              
              return (
                <div key={effort}>
                  <Box variant="awsui-key-label">
                    {icon} {t('report.coh.effortLabel.' + effort, { level: effort })}
                  </Box>
                  <Box fontSize="heading-l" fontWeight="bold" color={color}>
                    {count}
                  </Box>
                  <Box fontSize="body-s" color="text-body-secondary">
                    {t('report.coh.ofRecs', { pct: percentage.toFixed(1) })}
                  </Box>
                </div>
              );
            })}
          </ColumnLayout>
        </Container>

        {/* ROI Analysis */}
        <Container
          header={
            <Header variant="h3">
              {t('report.coh.roi')}
            </Header>
          }
        >
          <ColumnLayout columns={3} variant="text-grid">
            <div>
              <Box variant="awsui-key-label">{t('report.coh.potentialMonthly')}</Box>
              <Box fontSize="heading-l" fontWeight="bold" color="text-status-success">
                ${keyMetrics.total_monthly_savings?.toLocaleString() || '0'}
              </Box>
              <Box fontSize="body-s" color="text-body-secondary">
                {t('report.coh.acrossAll')}
              </Box>
            </div>
            <div>
              <Box variant="awsui-key-label">{t('report.coh.avgSavings')}</Box>
              <Box fontSize="heading-l" fontWeight="bold" color="text-status-success">
                ${recommendations.length > 0 ? Math.round((keyMetrics.total_monthly_savings || 0) / recommendations.length).toLocaleString() : '0'}
              </Box>
              <Box fontSize="body-s" color="text-body-secondary">
                {t('report.coh.perRec')}
              </Box>
            </div>
            <div>
              <Box variant="awsui-key-label">{t('report.coh.quickAvailable')}</Box>
              <Box fontSize="heading-l" fontWeight="bold" color="text-status-success">
                {keyMetrics.quick_wins_count || 0}
              </Box>
              <Box fontSize="body-s" color="text-body-secondary">
                {t('report.coh.lowEffortOpps')}
              </Box>
            </div>
          </ColumnLayout>
        </Container>
      </SpaceBetween>
    );
  }

  function renderImplementationRoadmap() {
    const recommendations = cohData.recommendations || [];
    
    if (recommendations.length === 0) {
      return (
        <Box textAlign="center" color="inherit">
          <b>{t('report.coh.noRecsShort')}</b>
          <Box padding={{ bottom: 's' }} variant="p" color="inherit">
            {t('report.coh.roadmapPending')}
          </Box>
        </Box>
      );
    }

    // Generate roadmap phases based on recommendations
    const phases = [
      {
        phase: t('report.coh.phase1'),
        timeline: t('report.coh.phase1Time'),
        recommendations: recommendations.filter(r => 
          r.implementation_effort === 'low' && (r.monthly_savings || 0) > 0
        ),
        description: t('report.coh.phase1Desc')
      },
      {
        phase: t('report.coh.phase2'),
        timeline: t('report.coh.phase2Time'),
        recommendations: recommendations.filter(r => 
          r.implementation_effort === 'medium'
        ),
        description: t('report.coh.phase2Desc')
      },
      {
        phase: t('report.coh.phase3'),
        timeline: t('report.coh.phase3Time'),
        recommendations: recommendations.filter(r => 
          r.implementation_effort === 'high'
        ),
        description: t('report.coh.phase3Desc')
      }
    ];

    // Always show all phases, even if empty, to provide complete roadmap view
    return (
      <SpaceBetween size="m">
        {phases.map((phase, index) => {
          const expectedSavings = phase.recommendations.reduce((sum, rec) => sum + (rec.monthly_savings || 0), 0);
          const hasRecommendations = phase.recommendations.length > 0;
          
          return (
            <Container key={index}>
              <SpaceBetween size="s">
                <SpaceBetween size="s" direction="horizontal" alignItems="center">
                  <Header variant="h3">
                    {phase.phase}
                  </Header>
                  <Badge color="blue">
                    {phase.timeline}
                  </Badge>
                </SpaceBetween>
                
                <Box variant="p" color="text-body-secondary">
                  {phase.description}
                </Box>
                
                {hasRecommendations ? (
                  <>
                    <ColumnLayout columns={3} variant="text-grid">
                      <div>
                        <Box variant="awsui-key-label">{t('report.coh.expected')}</Box>
                        <Box fontSize="heading-m" fontWeight="bold" color="text-status-success">
                          {t('report.coh.perMonth', { amount: '$' + expectedSavings.toLocaleString() })}
                        </Box>
                      </div>
                      <div>
                        <Box variant="awsui-key-label">{t('report.coh.tabRecs')}</Box>
                        <Box fontSize="heading-m" fontWeight="bold">
                          {t('report.coh.items', { n: phase.recommendations.length })}
                        </Box>
                      </div>
                      <div>
                        <Box variant="awsui-key-label">{t('report.coh.status')}</Box>
                        <Badge color="grey">{t('report.coh.ready')}</Badge>
                      </div>
                    </ColumnLayout>

                    <div>
                      <Box variant="awsui-key-label" margin={{ bottom: 'xs' }}>
                        {t('report.coh.keyRecs')}
                      </Box>
                      <ul>
                        {phase.recommendations.slice(0, 3).map((rec, recIndex) => (
                          <li key={recIndex}>
                            {rec.title || t('report.coh.defaultTitle')} 
                            <span style={{ color: '#5f6b7a', fontSize: '0.9em' }}>
                              {' '}({t('report.coh.perMonth', { amount: '$' + (rec.monthly_savings || 0).toLocaleString() })})
                            </span>
                          </li>
                        ))}
                        {phase.recommendations.length > 3 && (
                          <li>
                            <Button 
                              variant="link" 
                              onClick={() => setActiveTabId('recommendations')}
                              ariaLabel={t('report.coh.viewMore', { n: phase.recommendations.length - 3 })}
                            >
                              {t('report.coh.andMore', { n: phase.recommendations.length - 3 })}
                            </Button>
                          </li>
                        )}
                      </ul>
                    </div>
                  </>
                ) : (
                  <Alert type="info" header={t('report.coh.noPhase', { phase: phase.phase })}>
                    {t('report.coh.phasePending')}
                  </Alert>
                )}
              </SpaceBetween>
            </Container>
          );
        })}
      </SpaceBetween>
    );
  }

  function renderTopOpportunities() {
    const topCategories = cohData.executive_summary?.top_categories || [];
    
    if (topCategories.length === 0) {
      return (
        <SpaceBetween size="s">
          <Alert type="info" header={t('report.coh.sourceInfo')}>
            {t('report.coh.sourceBodyEmpty')}
          </Alert>
          <Box textAlign="center" color="inherit">
            <b>{t('report.coh.noOpps')}</b>
            <Box padding={{ bottom: 's' }} variant="p" color="inherit">
              {t('report.coh.oppsPending')}
            </Box>
          </Box>
        </SpaceBetween>
      );
    }

    return (
      <SpaceBetween size="m">
        <Alert type="info" header={t('report.coh.sourceInfo')}>
          {t('report.coh.sourceBody')}
        </Alert>
        {topCategories.map((category, index) => (
          <Container key={index}>
            <SpaceBetween size="s" direction="horizontal">
              <div style={{ flex: 1 }}>
                <Header variant="h4">
                  {category.category?.charAt(0).toUpperCase() + category.category?.slice(1) || t('report.coh.unknownCategory')}
                </Header>
                <Box fontSize="body-s" color="text-body-secondary">
                  {getCategoryDescription(category.category, t)}
                </Box>
              </div>
              <div>
                <Box fontSize="heading-l" fontWeight="bold" color="text-status-success">
                  {t('report.coh.perMonth', { amount: '$' + (category.savings?.toLocaleString() || '0') })}
                </Box>
              </div>
            </SpaceBetween>
          </Container>
        ))}
      </SpaceBetween>
    );
  }
};

// Helper function to get category descriptions
function getCategoryDescription(category, t) {
  const descriptions = {
    'compute': t('report.coh.cat.compute'),
    'storage': t('report.coh.cat.storage'),
    'database': t('report.coh.cat.database'),
    'commitment': t('report.coh.cat.commitment'),
    'general': t('report.coh.cat.general')
  };
  
  return descriptions[category] || t('report.coh.cat.default');
}

export default CostOptimizationPage;