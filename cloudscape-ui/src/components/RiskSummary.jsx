import React, { useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import CopyToClipboard from '@cloudscape-design/components/copy-to-clipboard';
import Header from '@cloudscape-design/components/header';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';

import {
  getCostHighlights,
  getFrameworkLowlights,
  getQuickWins,
  getRegionRisk,
  getRiskPosture,
  getServicePillarMatrix,
  getTopFindings
} from '../utils/dataLoader';
import {
  formatCategory,
  formatCriticality,
  formatServiceName,
  getCriticalityColor,
  getRemediationForResource,
  getRiskColor
} from '../utils/formatters';
import { decodeHtml } from '../utils/htmlDecoder';
import EmptyState from './EmptyState';
import { useI18n } from '../i18n/I18nProvider';

/**
 * Risk Summary - a single ranked "what to fix first" view.
 *
 * Every figure is aggregated client-side from the report data already in memory;
 * no new backend output is required. Two constraints from the data shape drive
 * the design:
 *
 *  * Only failures reach api-full.json, so there are no PASS counts and no
 *    pass/fail health ratio. The service matrix uses severity-weighted finding
 *    counts instead.
 *  * `criticality` holds only H/M/L/I, so there is no CRITICAL tier to show.
 *
 * Sections that restate another page (frameworks, cost) are deliberately
 * compact and link out rather than duplicating the detail.
 */

const TOP_N = 10;

// Heat gradient for the service x pillar matrix. Cell background scales with
// the severity-weighted finding count relative to the busiest cell, so the eye
// lands on the worst service/pillar intersection.
const heatStyle = (weight, maxWeight) => {
  if (!weight) {
    return { backgroundColor: 'transparent', color: '#5f6b7a' };
  }

  const intensity = maxWeight > 0 ? weight / maxWeight : 0;

  // Pale amber through to deep red. Text flips to white once the background is
  // dark enough that dark text would fail contrast.
  const background = `rgba(211, 50, 18, ${0.08 + intensity * 0.82})`;

  return {
    backgroundColor: background,
    color: intensity > 0.55 ? '#ffffff' : '#16191f',
    fontWeight: 600,
    textAlign: 'center',
    borderRadius: '4px',
    padding: '6px 8px'
  };
};

const StatBlock = ({ label, value, color, description }) => (
  <div>
    <Box variant="awsui-key-label">{label}</Box>
    <Box fontSize="display-l" fontWeight="bold" color={color}>
      {value}
    </Box>
    {description && (
      <Box variant="small" color="text-body-secondary">{description}</Box>
    )}
  </div>
);

/**
 * Render the CLI cell for one quick-win row.
 *
 * Commands are resolved per resource by the Python backend, so a check that
 * affects many resources has many commands and no single one belongs in a
 * table cell. Only an unambiguous single-resource command is offered as
 * copyable; anything else links to the service page where every command is
 * listed. This keeps the page from ever presenting a template as runnable.
 */
const CommandCell = ({ finding, onNavigate }) => {
  const { t } = useI18n();
  const regions = Object.keys(finding.affectedResources || {});
  const singleRegion = regions.length === 1 ? regions[0] : null;
  const identifiers = singleRegion ? finding.affectedResources[singleRegion] : [];

  if (singleRegion && identifiers.length === 1) {
    const resolved = getRemediationForResource(finding, singleRegion, identifiers[0]);

    if (resolved && !(resolved.unresolved || []).length) {
      return (
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: '4px' }}>
          <Box variant="code" fontSize="body-s">
            {resolved.command}
          </Box>
          <CopyToClipboard
            copyButtonAriaLabel={t('report.findings.copyCli', { name: finding.checkName })}
            copySuccessText={t('report.findings.copied')}
            copyErrorText={t('report.findings.copyFailed')}
            textToCopy={resolved.command}
            variant="icon"
          />
        </div>
      );
    }
  }

  return (
    <SpaceBetween size="xxs">
      <Box variant="small" color="text-status-warning">
        {t('report.risk.specificCommands', { n: finding.resourceCount })}
      </Box>
      <Link onFollow={() => onNavigate(finding.service)} variant="secondary">
        {t('report.risk.viewCommands', { service: formatServiceName(finding.service) })}
      </Link>
    </SpaceBetween>
  );
};

const RiskSummary = ({ data }) => {
  const { t } = useI18n();
  const navigate = useNavigate();

  const posture = useMemo(() => getRiskPosture(data), [data]);
  const topFindings = useMemo(() => getTopFindings(data).slice(0, TOP_N), [data]);
  const quickWins = useMemo(() => getQuickWins(data, TOP_N), [data]);
  const matrix = useMemo(() => getServicePillarMatrix(data), [data]);
  const regionRisk = useMemo(() => getRegionRisk(data), [data]);
  const frameworks = useMemo(() => getFrameworkLowlights(data), [data]);
  const cost = useMemo(() => getCostHighlights(data), [data]);

  const goToService = (service) => navigate(`/service/${service.toLowerCase()}`);

  if (posture.totalChecks === 0) {
    return (
      <Container header={<Header variant="h1">{t('report.risk.title')}</Header>}>
        <EmptyState
          title={t('report.risk.noFindings')}
          description={t('report.risk.noFindingsDesc')}
          icon="status-positive"
        />
      </Container>
    );
  }

  return (
    <SpaceBetween size="l">
      <Header
        variant="h1"
        description={t('report.risk.description')}
      >
        {t('report.risk.title')}
      </Header>

      {/* Risk posture -- the one account-wide total the dashboard does not show */}
      <Container header={<Header variant="h2">{t('report.risk.posture')}</Header>}>
        <SpaceBetween size="m">
          <ColumnLayout columns={4} variant="text-grid">
            <StatBlock
              label={t('report.risk.high')}
              value={posture.high}
              color="text-status-error"
            />
            <StatBlock
              label={t('report.risk.medium')}
              value={posture.medium}
              color="text-status-warning"
            />
            <StatBlock
              label={t('report.risk.low')}
              value={posture.low}
              color="text-status-info"
            />
            <StatBlock
              label={t('report.risk.runnable')}
              value={posture.remediableChecks}
              color="text-status-success"
              description={
                posture.lowRiskRemediableChecks > 0
                  ? t('report.risk.lowRisk', { n: posture.lowRiskRemediableChecks })
                  : t('report.risk.noneLowRisk')
              }
            />
          </ColumnLayout>

          <Box variant="p" color="text-body-secondary">
            {t('report.risk.postureLine', { findings: posture.totalFindings, checks: posture.totalChecks, services: posture.totalServices })}
            {posture.totalResources > 0 && ' ' + t('report.risk.postureResources', { n: posture.totalResources })}
          </Box>

          {/* Call out the worst region up front: on a multi-region scan the
              region carrying the most weighted risk is often not the one the
              team watches. Only meaningful once more than one region has findings. */}
          {regionRisk.regions.length > 1 && (
            <Alert type="warning" header={t('report.risk.highestRegion', { region: regionRisk.regions[0].region })}>
              {t('report.risk.regionLine', { total: regionRisk.regions[0].total, services: regionRisk.regions[0].serviceCount })}
              {regionRisk.regions[0].high > 0 && ' ' + t('report.risk.regionHigh', { n: regionRisk.regions[0].high })}
            </Alert>
          )}
        </SpaceBetween>
      </Container>

      {/* Regional risk -- surfaces the region nobody is watching */}
      <Container
        header={
          <Header
            variant="h2"
            description={t('report.risk.regionsDesc')}
          >
            {t('report.risk.regionsTitle')}
          </Header>
        }
      >
        <SpaceBetween size="m">
          {regionRisk.hasRegionalFindings ? (
            <Table
              variant="embedded"
              columnDefinitions={[
                {
                  id: 'region',
                  header: t('report.risk.region'),
                  cell: item => <Box fontWeight="bold">{item.region}</Box>
                },
                {
                  id: 'total',
                  header: t('report.risk.findings'),
                  cell: item => (
                    <div style={heatStyle(item.weight, regionRisk.maxWeight)}>
                      {item.total}
                    </div>
                  ),
                  width: 130
                },
                {
                  id: 'high',
                  header: t('report.risk.high'),
                  cell: item => item.high > 0
                    ? <StatusIndicator type="error">{item.high}</StatusIndicator>
                    : <Box color="text-status-inactive">—</Box>,
                  width: 110
                },
                {
                  id: 'medium',
                  header: t('report.risk.medium'),
                  cell: item => item.medium > 0
                    ? <StatusIndicator type="warning">{item.medium}</StatusIndicator>
                    : <Box color="text-status-inactive">—</Box>,
                  width: 120
                },
                {
                  id: 'low',
                  header: t('report.risk.low'),
                  cell: item => item.low > 0
                    ? <StatusIndicator type="info">{item.low}</StatusIndicator>
                    : <Box color="text-status-inactive">—</Box>,
                  width: 110
                },
                {
                  id: 'services',
                  header: t('report.risk.servicesAffected'),
                  cell: item => item.serviceCount
                }
              ]}
              items={regionRisk.regions}
              wrapLines
            />
          ) : (
            <Box variant="p" color="text-body-secondary">
              {t('report.risk.noRegional')}
            </Box>
          )}

          {regionRisk.global && (
            <Box variant="small" color="text-body-secondary">
              {t('report.risk.global', { n: regionRisk.global.total })}
            </Box>
          )}

          {/* The scanner only calls the regions passed to --regions, so an
              unlisted region contributes nothing above and must not be read as clean. */}
          <Alert type="info" header={t('report.risk.coverage')}>
            {regionRisk.scannedRegions.length > 0 ? (
              <>
                {t('report.risk.coveredRegions', { regions: regionRisk.scannedRegions.join(', ') })}
              </>
            ) : (
              <>
                {t('report.risk.coverageNone')}
              </>
            )}
          </Alert>
        </SpaceBetween>
      </Container>

      {/* Service x pillar matrix -- neither existing view crosses these axes */}
      <Container
        header={
          <Header
            variant="h2"
            description={t('report.risk.matrixDesc')}
          >
            {t('report.risk.matrixTitle')}
          </Header>
        }
      >
        {matrix.rows.length === 0 ? (
          <Box variant="p" color="text-body-secondary">
            {t('report.risk.noPillar')}
          </Box>
        ) : (
          <Table
            variant="embedded"
            columnDefinitions={[
              {
                id: 'service',
                header: t('report.risk.service'),
                cell: item => (
                  <Link onFollow={() => goToService(item.service)}>
                    {formatServiceName(item.service)}
                  </Link>
                )
              },
              ...matrix.pillars.map(pillar => ({
                id: pillar,
                header: formatCategory(pillar),
                cell: item => {
                  const cell = item.cells[pillar];
                  return (
                    <div style={heatStyle(cell?.weight || 0, matrix.maxWeight)}>
                      {cell ? cell.count : '—'}
                    </div>
                  );
                }
              })),
              {
                id: 'total',
                header: t('report.risk.total'),
                cell: item => <Box fontWeight="bold">{item.totalCount}</Box>
              }
            ]}
            items={matrix.rows}
            wrapLines
          />
        )}
      </Container>

      {/* Top findings by impact -- severity weight x affected resources */}
      <Table
        variant="container"
        columnDefinitions={[
          {
            id: 'rank',
            header: '#',
            cell: (item) => topFindings.indexOf(item) + 1,
            width: 60
          },
          {
            id: 'action',
            header: t('report.risk.finding'),
            cell: item => (
              <Link onFollow={() => goToService(item.service)}>
                {decodeHtml(item.shortDesc)}
              </Link>
            )
          },
          {
            id: 'service',
            header: t('report.risk.service'),
            cell: item => formatServiceName(item.service),
            width: 120
          },
          {
            id: 'pillar',
            header: t('report.risk.pillar'),
            cell: item => formatCategory(item.category),
            width: 140
          },
          {
            id: 'severity',
            header: t('report.risk.severity'),
            cell: item => (
              <Badge color={getCriticalityColor(item.severity)}>
                {formatCriticality(item.severity)}
              </Badge>
            ),
            width: 120
          },
          {
            id: 'resources',
            header: t('report.risk.resources'),
            cell: item => item.resourceCount,
            width: 110
          },
          {
            id: 'fix',
            header: t('report.risk.cliFix'),
            cell: item => item.remediation
              ? <Badge color={getRiskColor(item.remediationRisk)}>
                  {item.remediationRisk || t('report.risk.available')}
                </Badge>
              : <Box color="text-status-inactive">—</Box>,
            width: 110
          }
        ]}
        items={topFindings}
        header={
          <Header
            variant="h2"
            counter={`(${topFindings.length})`}
            description={t('report.risk.topDesc')}
            actions={
              <Button onClick={() => navigate('/page/findings')}>
                {t('report.risk.allFindings')}
              </Button>
            }
          >
            {t('report.risk.topTitle')}
          </Header>
        }
        wrapLines
      />

      {/* Quick wins -- low-risk first, other risk levels as a fallback */}
      <Table
        variant="container"
        columnDefinitions={[
          {
            id: 'rank',
            header: '#',
            cell: (item) => quickWins.items.indexOf(item) + 1,
            width: 60
          },
          {
            id: 'action',
            header: t('report.risk.action'),
            cell: item => (
              <Link onFollow={() => goToService(item.service)}>
                {decodeHtml(item.shortDesc)}
              </Link>
            )
          },
          {
            id: 'service',
            header: t('report.risk.service'),
            cell: item => formatServiceName(item.service),
            width: 110
          },
          {
            id: 'resources',
            header: t('report.risk.resources'),
            cell: item => item.resourceCount,
            width: 100
          },
          {
            id: 'risk',
            header: t('report.risk.risk'),
            cell: item => (
              <Badge color={getRiskColor(item.remediationRisk)}>
                {item.remediationRisk || t('report.risk.unrated')}
              </Badge>
            ),
            width: 110
          },
          {
            id: 'command',
            header: t('report.risk.cliCommand'),
            cell: item => <CommandCell finding={item} onNavigate={goToService} />
          }
        ]}
        items={quickWins.items}
        header={
          <Header
            variant="h2"
            counter={`(${quickWins.items.length})`}
            description={t('report.risk.recsDesc')}
          >
            {t('report.risk.recsTitle')}
          </Header>
        }
        empty={
          <EmptyState
            title={t('report.risk.noRunnable')}
            description={t('report.risk.noRunnableDesc')}
            icon="status-info"
          />
        }
        wrapLines
      />

      {quickWins.fallback && (
        <Alert type="warning" header={t('report.risk.noLowRisk')}>
          {t('report.risk.noLowRiskBody')}
        </Alert>
      )}

      {/* Compliance lowlights -- compresses the framework overview page */}
      {frameworks.worst.length > 0 && (
        <Container
          header={
            <Header
              variant="h2"
              description={t('report.risk.fwDesc')}
              actions={
                <Button onClick={() => navigate('/framework/overview')}>
                  {t('report.risk.allFrameworks')}
                </Button>
              }
            >
              {t('report.risk.fwTitle')}
            </Header>
          }
        >
          <SpaceBetween size="m">
            <ColumnLayout columns={frameworks.worst.length} variant="text-grid">
              {frameworks.worst.map(framework => (
                <div key={framework.name}>
                  <Box variant="awsui-key-label">{framework.name}</Box>
                  <Box
                    fontSize="display-l"
                    fontWeight="bold"
                    color={framework.pct >= 80 ? 'text-status-success' : 'text-status-error'}
                  >
                    {framework.pct}%
                  </Box>
                  <Box variant="small" color="text-body-secondary">
                    {t('report.risk.fwLine', { needAttention: framework.needAttention, assessed: framework.assessed, total: framework.total })}
                  </Box>
                </div>
              ))}
            </ColumnLayout>

            {frameworks.overallPct !== null && (
              <Box variant="small" color="text-body-secondary">
                {t('report.risk.fwOverall', { n: frameworks.frameworkCount, pct: frameworks.overallPct })}
              </Box>
            )}
          </SpaceBetween>
        </Container>
      )}

      {/* Cost teaser -- the only pillar with a dollar figure; hidden when COH is unavailable */}
      {cost && (
        <Container
          header={
            <Header
              variant="h2"
              description={t('report.risk.costDesc')}
              actions={
                <Button onClick={() => navigate('/page/coh')}>
                  {t('report.risk.viewRecs')}
                </Button>
              }
            >
              {t('report.risk.costTitle')}
            </Header>
          }
        >
          <ColumnLayout columns={cost.phaseOne ? 4 : 3} variant="text-grid">
            <StatBlock
              label={t('report.risk.monthly')}
              value={`$${cost.monthlySavings.toLocaleString()}`}
              color="text-status-success"
            />
            <StatBlock
              label={t('report.risk.annual')}
              value={`$${Math.round(cost.annualSavings).toLocaleString()}`}
              color="text-status-success"
            />
            <StatBlock
              label={t('report.risk.recommendations')}
              value={cost.recommendations}
              description={cost.highPriority > 0 ? t('report.risk.highPriority', { n: cost.highPriority }) : undefined}
            />
            {cost.phaseOne && (
              <StatBlock
                label={cost.phaseOne.timeframe}
                value={cost.phaseOne.count}
                description={t('report.risk.quickWins', { amount: '$' + cost.phaseOne.savings.toLocaleString() })}
              />
            )}
          </ColumnLayout>
        </Container>
      )}
    </SpaceBetween>
  );
};

export default RiskSummary;
