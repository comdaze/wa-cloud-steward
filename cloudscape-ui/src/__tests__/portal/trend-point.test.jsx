import { describe, expect, it } from 'vitest';
import { pillarCounts, pointCounts } from '../../portal/pages/views';

// The shape monitor/trend.py build_points writes and /posture, /trend return.
const POINT = {
  started_at: '2026-12-08T00:13:03Z', run_id: 'r', partial: false,
  counts: { open: 5, new: 1, resolved: 2, suppressed: 1, by_category: { O: 4, C: 1, X: 9 } },
};

describe('trend point', () => {
  it('reads totals from counts', () => {
    expect(pointCounts(POINT).open).toBe(5);
    expect(pointCounts(POINT).suppressed).toBe(1);
    expect(pointCounts(null)).toEqual({});
  });

  it('maps check categories to pillars and ignores unknown ones', () => {
    expect(pillarCounts(POINT)).toEqual({ operations: 4, cost: 1 });
    expect(pillarCounts(undefined)).toEqual({});
  });
});
