import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/react';
import { HashRouter } from 'react-router-dom';
import FindingsPage from '../components/FindingsPage';

const draw = (data) => render(<HashRouter><FindingsPage data={data} /></HashRouter>);

afterEach(cleanup);

describe('FindingsPage', () => {
  it('shows a warning instead of zero findings when extraction failed', () => {
    const { getByText, queryByText } = draw({
      customPage_findings: { columns: [], findings: [], suppressed: [], error: 'Findings extraction failed: bad workbook' },
    });
    expect(getByText('Findings unavailable')).toBeTruthy();
    expect(getByText(/Findings extraction failed: bad workbook/)).toBeTruthy();
    expect(queryByText(/Total active findings/)).toBeNull();
  });

  it('treats a missing findings list as unavailable', () => {
    const { getByText } = draw({});
    expect(getByText('Findings unavailable')).toBeTruthy();
  });

  it('still lists findings when extraction worked', () => {
    const { getByText, queryByText } = draw({
      customPage_findings: {
        columns: ['Region', 'Check'],
        findings: [{ service: 's3', Region: 'cn-north-1', Check: 'PublicAccessBlock', Status: 'New' }],
        suppressed: [],
      },
    });
    expect(queryByText('Findings unavailable')).toBeNull();
    expect(getByText(/Total active findings/)).toBeTruthy();
  });
});
