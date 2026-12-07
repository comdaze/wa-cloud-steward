import { useMemo } from 'react';
import Modal from '@cloudscape-design/components/modal';
import Box from '@cloudscape-design/components/box';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Header from '@cloudscape-design/components/header';
import Badge from '@cloudscape-design/components/badge';
import ColumnLayout from '@cloudscape-design/components/column-layout';

import { getSuppressions } from '../utils/dataLoader';
import { useI18n } from '../i18n/I18nProvider';

/**
 * SuppressionModal component - displays active suppressions
 * Requirements: 8.1, 8.2, 8.3, 8.4
 */
const SuppressionModal = ({ data, visible, onDismiss }) => {
  const { t } = useI18n();
  // Get suppression data
  const suppressionData = useMemo(() => {
    return getSuppressions(data);
  }, [data]);

  // Parse suppression data into service-level and resource-specific
  const unknown = t('report.suppressions.unknown');
  const { serviceLevelSuppressions, resourceSuppressions } = useMemo(() => {
    const serviceLevelList = [];
    const resourceList = [];

    if (!suppressionData) {
      return { serviceLevelSuppressions: [], resourceSuppressions: [] };
    }

    // Handle different suppression data formats
    if (Array.isArray(suppressionData)) {
      // Array format
      suppressionData.forEach((suppression, index) => {
        if (suppression.resources && suppression.resources.length > 0) {
          resourceList.push({
            id: index,
            service: suppression.service || unknown,
            ruleName: suppression.rule || suppression.ruleName || unknown,
            resources: suppression.resources.join(', ')
          });
        } else {
          serviceLevelList.push({
            id: index,
            service: suppression.service || unknown,
            ruleName: suppression.rule || suppression.ruleName || unknown,
            description: suppression.description || suppression.reason || t('report.suppressions.noDescription')
          });
        }
      });
    } else if (typeof suppressionData === 'object') {
      // Object format with serviceLevelSuppressions and resourceSuppressions
      if (suppressionData.serviceLevelSuppressions) {
        suppressionData.serviceLevelSuppressions.forEach((suppression, index) => {
          serviceLevelList.push({
            id: index,
            service: suppression.service || unknown,
            ruleName: suppression.rule || suppression.ruleName || unknown,
            description: suppression.description || suppression.reason || t('report.suppressions.noDescription')
          });
        });
      }

      if (suppressionData.resourceSuppressions) {
        suppressionData.resourceSuppressions.forEach((suppression, index) => {
          resourceList.push({
            id: index,
            service: suppression.service || unknown,
            ruleName: suppression.rule || suppression.ruleName || unknown,
            resources: Array.isArray(suppression.resources) 
              ? suppression.resources.join(', ')
              : suppression.resources || unknown
          });
        });
      }
    }

    return {
      serviceLevelSuppressions: serviceLevelList,
      resourceSuppressions: resourceList
    };
  }, [suppressionData, unknown, t]);

  // Calculate summary statistics
  const summaryStats = useMemo(() => {
    return {
      totalSuppressions: serviceLevelSuppressions.length + resourceSuppressions.length,
      serviceLevelCount: serviceLevelSuppressions.length,
      resourceSpecificCount: resourceSuppressions.length
    };
  }, [serviceLevelSuppressions, resourceSuppressions]);

  // Service-level suppressions column definitions
  const serviceLevelColumns = [
    {
      id: 'service',
      header: t('report.suppressions.service'),
      cell: item => item.service.toUpperCase(),
      width: 150
    },
    {
      id: 'ruleName',
      header: t('report.suppressions.ruleName'),
      cell: item => item.ruleName,
      width: 200
    },
    {
      id: 'description',
      header: t('report.suppressions.description'),
      cell: item => item.description
    }
  ];

  // Resource-specific suppressions column definitions
  const resourceColumns = [
    {
      id: 'service',
      header: t('report.suppressions.service'),
      cell: item => item.service.toUpperCase(),
      width: 150
    },
    {
      id: 'ruleName',
      header: t('report.suppressions.ruleName'),
      cell: item => item.ruleName,
      width: 200
    },
    {
      id: 'resources',
      header: t('report.suppressions.affected'),
      cell: item => (
        <Box fontSize="body-s">
          {item.resources}
        </Box>
      )
    }
  ];

  return (
    <Modal
      visible={visible}
      onDismiss={onDismiss}
      header={t('report.suppressions.title')}
      size="large"
    >
      <SpaceBetween size="l">
        {/* Summary statistics */}
        <Box>
          <Box variant="h3" padding={{ bottom: 's' }}>
            {t('report.suppressions.summary')}
          </Box>
          <ColumnLayout columns={3} variant="text-grid">
            <div>
              <Box variant="awsui-key-label">{t('report.suppressions.total')}</Box>
              <Box fontSize="display-l" fontWeight="bold">
                {summaryStats.totalSuppressions}
              </Box>
            </div>
            <div>
              <Box variant="awsui-key-label">{t('report.suppressions.serviceLevel')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-info">
                {summaryStats.serviceLevelCount}
              </Box>
            </div>
            <div>
              <Box variant="awsui-key-label">{t('report.suppressions.resourceSpecific')}</Box>
              <Box fontSize="display-l" fontWeight="bold" color="text-status-warning">
                {summaryStats.resourceSpecificCount}
              </Box>
            </div>
          </ColumnLayout>
        </Box>

        {/* Service-level suppressions table */}
        {serviceLevelSuppressions.length > 0 && (
          <Table
            columnDefinitions={serviceLevelColumns}
            items={serviceLevelSuppressions}
            header={
              <Header
                variant="h3"
                counter={`(${serviceLevelSuppressions.length})`}
              >
                {t('report.suppressions.serviceLevelTitle')}
              </Header>
            }
            empty={
              <Box textAlign="center" color="inherit">
                <Box variant="p" color="inherit">
                  {t('report.suppressions.noServiceLevel')}
                </Box>
              </Box>
            }
            wrapLines
          />
        )}

        {/* Resource-specific suppressions table */}
        {resourceSuppressions.length > 0 && (
          <Table
            columnDefinitions={resourceColumns}
            items={resourceSuppressions}
            header={
              <Header
                variant="h3"
                counter={`(${resourceSuppressions.length})`}
              >
                {t('report.suppressions.resourceSpecificTitle')}
              </Header>
            }
            empty={
              <Box textAlign="center" color="inherit">
                <Box variant="p" color="inherit">
                  {t('report.suppressions.noResource')}
                </Box>
              </Box>
            }
            wrapLines
          />
        )}

        {/* No suppressions message */}
        {summaryStats.totalSuppressions === 0 && (
          <Box textAlign="center" padding={{ vertical: 'l' }}>
            <Badge color="green">{t('report.suppressions.none')}</Badge>
            <Box variant="p" padding={{ top: 's' }} color="text-status-inactive">
              {t('report.suppressions.allActive')}
            </Box>
          </Box>
        )}
      </SpaceBetween>
    </Modal>
  );
};

export default SuppressionModal;
