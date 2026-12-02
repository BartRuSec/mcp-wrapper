import { describe, it, expect } from 'vitest';
import {
  preEscape,
  isPreEscaped,
  sanitizeFilePath,
  shellEscapeQuote,
  shellEscapeRemove,
  preprocessContext
} from './sanitizer.js';

describe('PreEscapedValue', () => {
  it('should create pre-escaped value', () => {
    const value = preEscape('test value');
    expect(value).toEqual({ preEscaped: 'test value' });
  });

  it('should detect pre-escaped values', () => {
    const preEscaped = preEscape('test');
    expect(isPreEscaped(preEscaped)).toBe(true);
  });

  it('should not detect regular values as pre-escaped', () => {
    expect(isPreEscaped('test')).toBe(false);
    expect(isPreEscaped(123)).toBe(false);
    expect(isPreEscaped(null)).toBe(false);
    expect(isPreEscaped(undefined)).toBe(false);
    expect(isPreEscaped({ other: 'value' })).toBe(false);
  });
});

describe('sanitizeFilePath', () => {
  it('should sanitize and pre-escape filepath with spaces', () => {
    const result = sanitizeFilePath('File name.pdf');

    expect(result.safe).toBe(true);
    expect(result.warnings).toEqual([]);
    expect(isPreEscaped(result.value)).toBe(true);

    if (isPreEscaped(result.value)) {
      expect(result.value.preEscaped).toMatch(/File name\.pdf/);
      expect(result.value.preEscaped).toMatch(/['"]/); // Should be quoted
    }
  });

  it('should block path traversal and pre-escape', () => {
    const result = sanitizeFilePath('../../../etc/passwd');

    expect(result.safe).toBe(false);
    expect(result.warnings.length).toBeGreaterThan(0);
    expect(isPreEscaped(result.value)).toBe(true);

    if (isPreEscaped(result.value)) {
      expect(result.value.preEscaped).toContain('passwd');
      expect(result.value.preEscaped).not.toContain('..');
    }
  });

  it('should remove dangerous characters and pre-escape', () => {
    const result = sanitizeFilePath('file; rm -rf /');

    expect(result.safe).toBe(true);
    expect(isPreEscaped(result.value)).toBe(true);

    if (isPreEscaped(result.value)) {
      expect(result.value.preEscaped).not.toContain(';');
      expect(result.value.preEscaped).toContain('file');
    }
  });
});

describe('shellEscapeQuote', () => {
  it('should quote string with spaces on Unix', () => {
    const result = shellEscapeQuote('File name.pdf');
    expect(result).toMatch(/['"]/);
    expect(result).toContain('File name.pdf');
  });

  it('should handle empty strings', () => {
    const result = shellEscapeQuote('');
    expect(result).toBe("''");
  });

  it('should handle null/undefined', () => {
    expect(shellEscapeQuote(null)).toBe("''");
    expect(shellEscapeQuote(undefined)).toBe("''");
  });
});

describe('shellEscapeRemove', () => {
  it('should remove dangerous characters and quote', () => {
    const result = shellEscapeRemove('test; echo bad');
    expect(result).not.toContain(';');
    expect(result).toContain('test');
    expect(result).toContain('echo');
  });
});

describe('preprocessContext', () => {
  it('should pre-escape filepath properties', () => {
    const context = {
      file_path: 'My Document.pdf',
      other: 'value'
    };

    const inputSchema = {
      properties: {
        file_path: {
          type: 'string',
          security: 'filepath'
        },
        other: {
          type: 'string'
        }
      }
    };

    const { sanitizedContext } = preprocessContext(context, inputSchema);

    expect(isPreEscaped(sanitizedContext.file_path)).toBe(true);
    expect(isPreEscaped(sanitizedContext.other)).toBe(false);
    expect(sanitizedContext.other).toBe('value');
  });

  it('should generate warnings for path traversal', () => {
    const context = {
      file_path: '../../../etc/passwd'
    };

    const inputSchema = {
      properties: {
        file_path: {
          type: 'string',
          security: 'filepath'
        }
      }
    };

    const { warnings } = preprocessContext(context, inputSchema);

    expect(warnings.length).toBeGreaterThan(0);
    expect(warnings.some(w => w.includes('traversal'))).toBe(true);
  });
});
