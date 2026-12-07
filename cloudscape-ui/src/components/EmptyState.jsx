import React from 'react';
import Box from '@cloudscape-design/components/box';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Icon from '@cloudscape-design/components/icon';
import { useI18n } from '../i18n/I18nProvider';

/**
 * EmptyState component
 * Displays a user-friendly message when no data is available
 */
const EmptyState = ({ 
  title,
  description,
  icon = 'status-info',
  iconColor = 'text-status-inactive'
}) => {
  const { t } = useI18n();
  title = title ?? t('report.empty.title');
  description = description ?? t('report.empty.description');
  return (
    <Box textAlign="center" padding={{ vertical: 'xxl' }}>
      <SpaceBetween size="m">
        <Box>
          <Icon name={icon} size="big" variant={iconColor} />
        </Box>
        <Box variant="h3" color="text-status-inactive">
          {title}
        </Box>
        <Box variant="p" color="text-status-inactive">
          {description}
        </Box>
      </SpaceBetween>
    </Box>
  );
};

export default EmptyState;
