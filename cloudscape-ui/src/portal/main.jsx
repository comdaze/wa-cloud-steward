import React from 'react';
import ReactDOM from 'react-dom/client';
import { I18nProvider } from '../i18n/I18nProvider';
import PortalApp from './PortalApp';

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <I18nProvider>
      <PortalApp />
    </I18nProvider>
  </React.StrictMode>,
);
