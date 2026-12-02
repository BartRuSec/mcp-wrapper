import { describe, it, expect } from 'vitest';
import { renderSecureTemplate } from './mustache.js';
import { SecurityPolicyManager } from '../security/policies.js';
import { preprocessContext } from '../security/sanitizer.js';

describe('renderSecureTemplate - Apache Tika filepath with spaces', () => {
  const createTestContext = () => ({
    allowedPaths: ['./'],
    policyManager: new SecurityPolicyManager({ level: 'moderate' }),
    escapeMode: 'quote' as const
  });

  it('should correctly render apache-tika command with filepath containing spaces', () => {
    const template = 'if [ -f {{input_file_path}} ]; then java -jar ~/.mcp-wrapper/tika-app.jar --text --encoding={{encoding}} {{input_file_path}}; else echo "Error: File does not exist" && exit 1; fi';

    const context = {
      input_file_path: 'My Document.pdf',
      encoding: 'UTF-8'
    };

    const inputSchema = {
      properties: {
        input_file_path: {
          type: 'string',
          security: 'filepath'
        },
        encoding: {
          type: 'string'
        }
      }
    };

    const result = renderSecureTemplate(template, context, createTestContext(), inputSchema);

    console.log('Rendered command:', result);

    // Should contain the filepath quoted (once, not double)
    expect(result).toMatch(/if \[ -f ['"]My Document\.pdf['"] \]/);

    // Should contain the filepath in the java command (quoted once)
    expect(result).toMatch(/java -jar .* ['"]My Document\.pdf['"]/);

    // Should NOT have double quotes like ''My Document.pdf''
    expect(result).not.toContain("''My Document.pdf''");
    expect(result).not.toContain('""My Document.pdf""');

    // Encoding should be quoted
    expect(result).toMatch(/--encoding=['"]UTF-8['"]/);
  });

  it('should handle filepath with special characters and spaces', () => {
    const template = 'if [ -f {{input_file_path}} ]; then java -jar ~/.mcp-wrapper/tika-app.jar --text --encoding={{encoding}} {{input_file_path}}; else echo "Error: File does not exist" && exit 1; fi';

    const context = {
      input_file_path: 'Project Report (Final).pdf',
      encoding: 'UTF-8'
    };

    const inputSchema = {
      properties: {
        input_file_path: {
          type: 'string',
          security: 'filepath'
        },
        encoding: {
          type: 'string'
        }
      }
    };

    const result = renderSecureTemplate(template, context, createTestContext(), inputSchema);

    console.log('Rendered command with parentheses:', result);

    // Parentheses are removed by sanitizeFilePath for security
    expect(result).toMatch(/['"]Project Report Final\.pdf['"]/);

    // Should NOT have double quotes
    expect(result).not.toMatch(/['"]['"]Project Report/);
  });

  it('should handle dangerous filepath attempts', () => {
    const template = 'if [ -f {{input_file_path}} ]; then java -jar ~/.mcp-wrapper/tika-app.jar --text --encoding={{encoding}} {{input_file_path}}; else echo "Error: File does not exist" && exit 1; fi';

    const context = {
      input_file_path: 'file; rm -rf /',
      encoding: 'UTF-8'
    };

    const inputSchema = {
      properties: {
        input_file_path: {
          type: 'string',
          security: 'filepath'
        },
        encoding: {
          type: 'string'
        }
      }
    };

    const result = renderSecureTemplate(template, context, createTestContext(), inputSchema);

    console.log('Rendered command with injection attempt:', result);

    // The semicolon command separator should be removed
    expect(result).not.toContain('; rm');
    // The text "rm -rf /" remains but is now literal (not executed) since ; is removed
    expect(result).toContain('file rm -rf /'); // Now safe literal text
  });

  it('should handle docs/security.md path', () => {
    const template = 'if [ -f {{input_file_path}} ]; then java -jar ~/.mcp-wrapper/tika-app.jar --text --encoding={{encoding}} {{input_file_path}}; else echo "Error: File does not exist"; fi';

    const context = {
      input_file_path: 'docs/security.md',
      encoding: 'UTF-8'
    };

    const inputSchema = {
      properties: {
        input_file_path: {
          type: 'string',
          security: 'filepath'
        },
        encoding: {
          type: 'string'
        }
      }
    };

    const result = renderSecureTemplate(template, context, createTestContext(), inputSchema);

    console.log('====================================');
    console.log('Input: docs/security.md');
    console.log('====================================');
    console.log('Rendered command:');
    console.log(result);
    console.log('====================================');
    console.log('Length:', result.length);
    console.log('====================================');

    // Should contain the path quoted
    expect(result).toMatch(/docs\/security\.md/);
  });

  it('should show what preprocessContext returns', () => {
    const context = {
      input_file_path: 'docs/security.md',
      encoding: 'UTF-8'
    };

    const inputSchema = {
      properties: {
        input_file_path: {
          type: 'string',
          security: 'filepath'
        },
        encoding: {
          type: 'string'
        }
      }
    };

    const { sanitizedContext } = preprocessContext(context, inputSchema, ['./']);

    console.log('====================================');
    console.log('Original context:', context);
    console.log('====================================');
    console.log('Sanitized context:', JSON.stringify(sanitizedContext, null, 2));
    console.log('====================================');
    console.log('Type of input_file_path:', typeof sanitizedContext.input_file_path);
    console.log('====================================');
    console.log('Value:', sanitizedContext.input_file_path);
    console.log('====================================');
    console.log('toString():', String(sanitizedContext.input_file_path));
    console.log('====================================');
  });
});
