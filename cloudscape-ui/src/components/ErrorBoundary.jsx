import React from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useI18n } from '../i18n/I18nProvider';

function ErrorFallback({ error, errorInfo, onReset }) {
  const { t } = useI18n();
  return (
    <Box padding="l">
        <Alert
          type="error"
          header={t('report.error.title')}
          action={
            <Button onClick={onReset}>
              {t('report.error.reload')}
            </Button>
          }
        >
          <SpaceBetween size="m">
            <Box variant="p">
              {t('report.error.body')}
            </Box>
            
            {error && (
              <Box variant="code">
                {error.toString()}
              </Box>
            )}
            
            <Box variant="p">
              <strong>{t('report.error.whatYouCanDo')}</strong>
            </Box>
            <ul>
              <li>{t('report.error.tipReload')}</li>
              <li>{t('report.error.tipBrowser')}</li>
              <li>{t('report.error.tipConsole')}</li>
              <li>{t('report.error.tipCorrupt')}</li>
            </ul>
            
            {process.env.NODE_ENV === 'development' && errorInfo && (
              <details style={{ whiteSpace: 'pre-wrap', marginTop: '1rem' }}>
                <summary>{t('report.error.devDetails')}</summary>
                <Box variant="code" margin={{ top: 's' }}>
                  {errorInfo.componentStack}
                </Box>
              </details>
            )}
          </SpaceBetween>
        </Alert>
      </Box>
  );
}

/**
 * ErrorBoundary component
 * Catches React errors and displays a user-friendly error message
 */
class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { 
      hasError: false,
      error: null,
      errorInfo: null
    };
  }

  static getDerivedStateFromError(error) {
    // Update state so the next render will show the fallback UI
    return { hasError: true };
  }

  componentDidCatch(error, errorInfo) {
    // Log error details to console
    console.error('ErrorBoundary caught an error:', error, errorInfo);
    
    this.setState({
      error,
      errorInfo
    });
  }

  handleReset = () => {
    this.setState({ 
      hasError: false,
      error: null,
      errorInfo: null
    });
    
    // Reload the page to reset the app
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return <ErrorFallback error={this.state.error} errorInfo={this.state.errorInfo} onReset={this.handleReset} />;
    }

    return this.props.children;
  }
}

export default ErrorBoundary;
