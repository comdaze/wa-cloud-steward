import { describe, it, expect } from 'vitest';
import { render } from '@testing-library/react';
import { DescriptionRenderer } from '../components/FrameworkDetail';
import { renderHtml } from '../utils/htmlDecoder';

// What frameworks/Framework.py emits for a failing check: identifiers are entity-escaped.
const ESCAPED_NAME = 'KeyPair::&lt;img src=x onerror=alert(1)&gt;';
const FAILING_CELL =
  "<dl><dt class='text-danger'><i class='fas fa-times'></i> [ec2.KeyPairUnused] - Remove unused key pairs</dt>" +
  "<ul><li><b>[cn-north-1]</b>" + ESCAPED_NAME + ", KeyPair::ok-key</li></ul></dd></dl>";

describe('FrameworkDetail DescriptionRenderer', () => {
  it('renders scanned-account identifiers as text, never as markup', () => {
    const { container } = render(<DescriptionRenderer html={FAILING_CELL} />);
    expect(container.querySelector('img')).toBeNull();
    expect(container.textContent).toContain('[cn-north-1]');
    expect(container.textContent).toContain('KeyPair::<img src=x onerror=alert(1)>, KeyPair::ok-key');
    expect(container.textContent).toContain('ec2.KeyPairUnused');
    expect(container.textContent).toContain('Remove unused key pairs');
  });

  it('keeps repo-authored HTML in the fallback without decoding entities', () => {
    const html = '<small><i>Manual review</i></small> &lt;script&gt;';
    const { container } = render(<DescriptionRenderer html={html} />);
    expect(container.querySelector('small')).not.toBeNull();
    expect(container.querySelector('script')).toBeNull();
    expect(container.textContent).toContain('<script>');
  });
});

describe('renderHtml', () => {
  it('does not turn escaped entities back into markup', () => {
    expect(renderHtml('&lt;img src=x&gt;').__html).toBe('&lt;img src=x&gt;');
    expect(renderHtml(null).__html).toBe('');
  });
});
