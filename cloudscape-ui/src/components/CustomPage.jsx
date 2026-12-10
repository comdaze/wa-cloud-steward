import React from 'react';
import { useParams } from 'react-router-dom';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import Box from '@cloudscape-design/components/box';
import Alert from '@cloudscape-design/components/alert';
import Table from '@cloudscape-design/components/table';
import SpaceBetween from '@cloudscape-design/components/space-between';
import FindingsPage from './FindingsPage';
import TrustedAdvisorPage from './TrustedAdvisorPage';
import CostOptimizationPage from './CostOptimizationPage';
import SankeyDiagram from './SankeyDiagram';
import { useI18n } from '../i18n/I18nProvider';

/**
 * CustomPage component
 * Displays custom pages like Findings, Modernize, TA
 */
const CustomPage = ({ data }) => {
  const { pageName } = useParams();
  const { t } = useI18n();
  
  if (!data || !pageName) {
    return (
      <Container>
        <Alert type="error">
          {t('report.custom.invalid')}
        </Alert>
      </Container>
    );
  }
  
  // Format page title
  const pageTitle = pageName === 'ta' ? t('report.ta.title') :
                   pageName === 'coh' ? t('report.custom.coh') :
                   pageName.charAt(0).toUpperCase() + pageName.slice(1);
  
  // Handle TA page separately (loads from ta.json)
  if (pageName === 'ta') {
    return <TrustedAdvisorPage />;
  }
  
  // Handle Cost Optimization Hub page
  if (pageName === 'coh') {
    return <CostOptimizationPage data={data} />;
  }
  
  // Handle Findings page (uses data from api-full.json)
  if (pageName === 'findings') {
    return <FindingsPage data={data} />;
  }
  
  // For other pages, check if data exists
  const pageKey = `customPage_${pageName}`;
  const pageData = data[pageKey];
  
  if (!pageData) {
    return (
      <Container>
        <Alert type="warning">
          {t('report.custom.notFound', { page: pageName })}
        </Alert>
      </Container>
    );
  }
  
  // Render based on page type
  if (pageName === 'modernize') {
    return renderModernizePage(pageData, pageTitle, t);
  }
  
  // Default rendering for unknown page types
  return (
    <Container header={<Header variant="h1">{pageTitle}</Header>}>
      <Box variant="p">
        {t('report.custom.notImplemented')}
      </Box>
      <Box variant="code">
        <pre>{JSON.stringify(pageData, null, 2)}</pre>
      </Box>
    </Container>
  );
};



/**
 * Render Modernize page with Sankey diagrams
 */
const renderModernizePage = (pageData, pageTitle, t) => {
  // Check if we have Sankey data
  const computesData = pageData?.Computes;
  const databasesData = pageData?.Databases;
  
  return (
    <SpaceBetween size="l">
      <Container header={<Header variant="h1">{pageTitle}</Header>}>
        <Box variant="p">
          <strong>{t('report.custom.pathways')}</strong> - {t('report.custom.pathwaysBody')}
        </Box>
        <Alert type="info" header={t('report.custom.beta')}>
          {t('report.custom.betaBody')}
        </Alert>
      </Container>
      
      {computesData && (
        <SankeyDiagram 
          title={t('report.custom.computeModernization')} 
          data={computesData}
          height={500}
        />
      )}
      
      {databasesData && (
        <SankeyDiagram 
          title={t('report.custom.databaseModernization')} 
          data={databasesData}
          height={400}
        />
      )}
      
      {/* Summary information */}
      <Container header={<Header variant="h2">{t('report.custom.summary')}</Header>}>
        <SpaceBetween size="m">
          {computesData && (
            <Box>
              <Box variant="h3">{t('report.custom.computeResources')}</Box>
              <Box variant="p">
                {(() => {
                  // Count modernization pathways (links that end with modernization targets)
                  const modernizationPathways = computesData.links?.filter(link => {
                    const targetNode = computesData.nodes?.[link.target];
                    return targetNode && targetNode.startsWith('_');
                  }).length || 0;
                  
                  // Count actual AWS resources (nodes that don't start with '_' and are leaf sources)
                  const sourceResourceIndices = new Set();
                  const targetResourceIndices = new Set();
                  
                  computesData.links?.forEach(link => {
                    sourceResourceIndices.add(link.source);
                    targetResourceIndices.add(link.target);
                  });
                  
                  // Find nodes that are only sources (never targets) - these are the root AWS resources
                  const rootResourceIndices = [...sourceResourceIndices].filter(index => 
                    !targetResourceIndices.has(index)
                  );
                  
                  const resourceCount = rootResourceIndices.length;
                  return t('report.custom.found.compute', { resources: resourceCount, pathways: modernizationPathways });
                })()}
              </Box>
            </Box>
          )}
          
          {databasesData && (
            <Box>
              <Box variant="h3">{t('report.custom.databaseResources')}</Box>
              <Box variant="p">
                {(() => {
                  // Count modernization pathways (links that end with modernization targets)
                  const modernizationPathways = databasesData.links?.filter(link => {
                    const targetNode = databasesData.nodes?.[link.target];
                    return targetNode && targetNode.startsWith('_');
                  }).length || 0;
                  
                  // Count actual AWS resources (nodes that don't start with '_' and are leaf sources)
                  const sourceResourceIndices = new Set();
                  const targetResourceIndices = new Set();
                  
                  databasesData.links?.forEach(link => {
                    sourceResourceIndices.add(link.source);
                    targetResourceIndices.add(link.target);
                  });
                  
                  // Find nodes that are only sources (never targets) - these are the root AWS resources
                  const rootResourceIndices = [...sourceResourceIndices].filter(index => 
                    !targetResourceIndices.has(index)
                  );
                  
                  const resourceCount = rootResourceIndices.length;
                  return t('report.custom.found.database', { resources: resourceCount, pathways: modernizationPathways });
                })()}
              </Box>
            </Box>
          )}
          
          <Box variant="p" color="text-body-secondary">
            <strong>{t('report.custom.nextSteps')}</strong> {t('report.custom.nextStepsBody')}
          </Box>
        </SpaceBetween>
      </Container>
    </SpaceBetween>
  );
};

/**
 * Render Trusted Advisor page
 */
const renderTAPage = (pageData, pageTitle, t) => {
  const ec2Data = pageData.ec2instance || {};
  const instances = ec2Data.items || [];
  
  return (
    <SpaceBetween size="l">
      <Container header={<Header variant="h1">{pageTitle}</Header>}>
        <Box variant="p">
          {t('report.custom.taEc2', { n: ec2Data.total || 0 })}
        </Box>
      </Container>
      
      <Container header={<Header variant="h2">{t('report.custom.ec2Recs')}</Header>}>
        <Table
          columnDefinitions={[
            {
              id: 'id',
              header: t('report.custom.instanceId'),
              cell: item => item.id || '-'
            },
            {
              id: 'platform',
              header: t('report.custom.platform'),
              cell: item => item.platform || '-'
            },
            {
              id: 'instanceType',
              header: t('report.custom.instanceType'),
              cell: item => item.instanceType || '-'
            },
            {
              id: 'keyTags',
              header: t('report.custom.keyTags'),
              cell: item => item.keyTags ? item.keyTags.join(', ') : '-'
            }
          ]}
          items={instances}
          loadingText={t('report.ta.loadingRecs')}
          empty={
            <Box textAlign="center" color="inherit">
              <b>{t('report.ta.noRecs')}</b>
              <Box padding={{ bottom: 's' }} variant="p" color="inherit">
                {t('report.custom.noTaRecs')}
              </Box>
            </Box>
          }
          sortingDisabled={false}
          variant="embedded"
        />
      </Container>
    </SpaceBetween>
  );
};

export default CustomPage;
