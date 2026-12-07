import React from 'react';
import './SkipToContent.css';
import { useI18n } from '../i18n/I18nProvider';

/**
 * SkipToContent component
 * Provides a "Skip to main content" link for keyboard users
 * This improves accessibility by allowing users to bypass navigation
 */
const SkipToContent = () => {
  const { t } = useI18n();
  const handleSkip = (e) => {
    e.preventDefault();
    const mainContent = document.getElementById('main-content');
    if (mainContent) {
      mainContent.focus();
      mainContent.scrollIntoView();
    }
  };

  return (
    <a 
      href="#main-content" 
      className="skip-to-content"
      onClick={handleSkip}
    >
      {t('report.skip')}
    </a>
  );
};

export default SkipToContent;
