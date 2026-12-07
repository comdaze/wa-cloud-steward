import React from 'react';
import TopNavigation from '@cloudscape-design/components/top-navigation';
import { useI18n } from '../i18n/I18nProvider';

const BRAND = 'Service Screener'; // product name, not translated

// Language names are shown in their own language, not through t().
const LANGUAGES = [{ id: 'en', text: 'English' }, { id: 'zh-CN', text: '简体中文' }]; // eslint-disable-line no-restricted-syntax

/**
 * TopNavigation component for Service Screener
 * Displays branding, account selector, and suppression indicator
 */
const ServiceScreenerTopNav = ({ accountId, availableAccounts = [], onAccountSwitch, hasSuppressions, onSuppressionClick }) => {
  const { t, locale, setLocale } = useI18n();
  const utilities = [];
  
  // Handle account switching
  const handleUtilityClick = (event) => {
    console.log('TopNavigation utility clicked:', event.detail);
    const { id } = event.detail;
    
    // Handle account switching
    if (availableAccounts.find(account => account.id === id)) {
      console.log('Switching to account:', id);
      if (onAccountSwitch) {
        onAccountSwitch(id);
      }
    }
  };
  
  // Debug logging
  console.log('TopNavigation render:', {
    accountId,
    availableAccounts,
    hasMultipleAccounts: availableAccounts.length > 1
  });
  
  // Language switch: no reload, the choice stays in the browser (design 8.1)
  utilities.push({
    type: 'menu-dropdown',
    text: t('report.top.language'),
    iconName: 'globe',
    items: LANGUAGES.map(language => ({ ...language, disabled: language.id === locale })),
    onItemClick: ({ detail }) => setLocale(detail.id)
  });

  // Add GitHub link
  utilities.push({
    type: 'button',
    text: t('report.top.github'),
    href: 'https://github.com/aws-samples/service-screener-v2',
    external: true,
    iconName: 'external'
  });
  
  // Add suppression indicator if suppressions are active
  if (hasSuppressions) {
    utilities.push({
      type: 'button',
      text: t('report.top.suppressions'),
      onClick: onSuppressionClick,
      iconName: 'status-warning',
      variant: 'primary-button'
    });
  }
  
  // Add account selector if multiple accounts available
  if (availableAccounts.length > 1) {
    utilities.push({
      type: 'menu-dropdown',
      text: accountId || t('report.top.unknownAccount'),
      iconName: 'user-profile',
      items: availableAccounts.map(account => ({
        id: account.id,
        text: account.id === accountId ? t('report.top.current', { label: account.label }) : account.label,
        disabled: account.id === accountId
      })),
      onItemClick: ({ detail }) => {
        console.log('Account menu item clicked:', detail);
        const { id } = detail;
        if (availableAccounts.find(account => account.id === id)) {
          console.log('Switching to account:', id);
          if (onAccountSwitch) {
            onAccountSwitch(id);
          }
        }
      }
    });
  } else {
    // Single account - show as info only
    utilities.push({
      type: 'menu-dropdown',
      text: accountId || t('report.top.unknownAccount'),
      iconName: 'user-profile',
      items: [
        {
          id: 'account-info',
          text: t('report.top.account', { id: accountId || t('report.top.unknown') }),
          disabled: true
        }
      ]
    });
  }
  
  return (
    <TopNavigation
      identity={{
        href: '#/',
        title: BRAND,
        logo: {
          src: 'data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDAiIGhlaWdodD0iNDAiIHZpZXdCb3g9IjAgMCA0MCA0MCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KICA8cmVjdCB3aWR0aD0iNDAiIGhlaWdodD0iNDAiIHJ4PSI0IiBmaWxsPSIjMjMyRjNFIi8+CiAgPHBhdGggZD0iTTEyIDEySDI4VjE2SDEyVjEyWiIgZmlsbD0iI0ZGOTkwMCIvPgogIDxwYXRoIGQ9Ik0xMiAyMEgyOFYyNEgxMlYyMFoiIGZpbGw9IiNGRjk5MDAiLz4KICA8cGF0aCBkPSJNMTIgMjhIMjhWMzJIMTJWMjhaIiBmaWxsPSIjRkY5OTAwIi8+Cjwvc3ZnPgo=',
          alt: BRAND
        }
      }}
      utilities={utilities}
      onUtilityClick={handleUtilityClick}
      i18nStrings={{
        searchIconAriaLabel: t('report.top.search'),
        searchDismissIconAriaLabel: t('report.top.closeSearch'),
        overflowMenuTriggerText: t('report.top.more'),
        overflowMenuTitleText: t('report.top.all'),
        overflowMenuBackIconAriaLabel: t('report.top.back'),
        overflowMenuDismissIconAriaLabel: t('report.top.closeMenu')
      }}
    />
  );
};

export default ServiceScreenerTopNav;
