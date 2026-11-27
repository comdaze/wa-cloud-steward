import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/react';
import TrustedAdvisorPage from '../components/TrustedAdvisorPage';

const HEADERS = ['Services', 'Findings', '# Error', '# Warning', '# OK', 'Last Updated'];

afterEach(() => {
  cleanup();
  delete window.__TA_DATA__;
});

describe('TrustedAdvisorPage', () => {
  it('marks a pillar that could not be read instead of showing it as clean', async () => {
    window.__TA_DATA__ = {
      error: '',
      pillars: {
        SECURITY: { headers: HEADERS, rows: [], totals: { Error: 0, Warning: 0, OK: 0 },
                    error: 'Not evaluated: ThrottlingException' },
        PERFORMANCE: { headers: HEADERS, rows: [], totals: { Error: 0, Warning: 0, OK: 0 } },
      },
    };
    const { findByText, getByText } = render(<TrustedAdvisorPage />);
    expect(await findByText('Some pillars were not evaluated')).toBeTruthy();
    expect(getByText('Security not evaluated')).toBeTruthy();
    expect(getByText('Not evaluated: ThrottlingException')).toBeTruthy();
  });

  it('shows no warning when every pillar was read', async () => {
    window.__TA_DATA__ = {
      error: '',
      pillars: {
        SECURITY: { headers: HEADERS, rows: [], totals: { Error: 0, Warning: 0, OK: 0 } },
      },
    };
    const { findByText, queryByText } = render(<TrustedAdvisorPage />);
    expect(await findByText('No recommendations')).toBeTruthy();
    expect(queryByText('Some pillars were not evaluated')).toBeNull();
  });
});
