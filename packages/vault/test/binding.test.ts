import { describe, expect, it } from 'vitest';
import {
  BINDING_INPUT_ISSUES,
  describeRequestTarget,
  describeSecretBinding,
  HTTP_BINDING_MISMATCHES,
  type HttpSecretBinding,
  httpBindingMatches,
  parseHttpBindingUrl,
  SECRET_PARAM_ISSUES,
  SECRET_PATH_PREFIX_MAX,
  SECRET_VALUE_ISSUES,
  SECRET_VALUE_MAX,
  SECRET_VALUE_MIN_HTTP,
  SecretBindingInputError,
  type SmtpSecretBinding,
  secretParamIssue,
  secretValueIssue,
  smtpBindingMatches,
} from '../src/binding/index.ts';

const BINDING = {
  origin: 'https://api.example.com',
  pathPrefix: '/v1/',
  placement: 'bearer',
  paramName: null,
} as const;

const codeOf = (input: string, opts?: Parameters<typeof parseHttpBindingUrl>[1]): string | undefined => {
  try {
    parseHttpBindingUrl(input, opts);
  } catch (error) {
    if (error instanceof SecretBindingInputError) return error.code;
    throw error;
  }
  return undefined;
};

describe('secret parameter and value rules', () => {
  it('validates values by code without ever repeating them', () => {
    const secret = 'Bearer abc-123-very-secret';
    expect(secretValueIssue(secret, { kind: 'http', placement: 'bearer' })).toBe('value_bearer_prefix');
    expect(secretValueIssue('bearer xyz', { kind: 'http', placement: 'bearer' })).toBe('value_bearer_prefix');
    expect(secretValueIssue('Bearer-token-1', { kind: 'http', placement: 'bearer' })).toBeNull();
    expect(secretValueIssue('Bearer xyz', { kind: 'http', placement: 'header' })).toBeNull();
    expect(secretValueIssue('', { kind: 'smtp' })).toBe('value_empty');
    expect(secretValueIssue('x'.repeat(SECRET_VALUE_MAX + 1), { kind: 'smtp' })).toBe('value_too_long');
    expect(secretValueIssue('x'.repeat(SECRET_VALUE_MAX), { kind: 'smtp' })).toBeNull();
    expect(secretValueIssue('line\nbreak', { kind: 'smtp' })).toBe('value_control_chars');
    expect(secretValueIssue('del\u007fchar', { kind: 'smtp' })).toBe('value_control_chars');
    expect(secretValueIssue('tab\there', { kind: 'http', placement: 'header' })).toBe('value_control_chars');
    expect(secretValueIssue('heslo-ľščť', { kind: 'smtp' })).toBeNull();
    expect(secretValueIssue('ľščťľščť', { kind: 'http', placement: 'query' })).toBe(
      'value_not_printable_ascii',
    );
    expect(secretValueIssue('ľščťľščť', { kind: 'http', placement: 'header' })).toBe(
      'value_not_printable_ascii',
    );
    expect(secretValueIssue('a+b/c=d%e', { kind: 'http', placement: 'query' })).toBeNull();
    expect(
      secretValueIssue('x'.repeat(SECRET_VALUE_MIN_HTTP), { kind: 'http', placement: 'header' }),
    ).toBeNull();
    // HTTP values need at least 8 characters; SMTP passwords only need to be non-empty.
    for (const placement of ['bearer', 'header', 'query'] as const) {
      expect(secretValueIssue('x'.repeat(SECRET_VALUE_MIN_HTTP - 1), { kind: 'http', placement })).toBe(
        'value_too_short',
      );
      expect(secretValueIssue('', { kind: 'http', placement })).toBe('value_empty');
    }
    expect(secretValueIssue('x', { kind: 'smtp' })).toBeNull();
    // Too short is reported before the content checks.
    expect(secretValueIssue('a\nb', { kind: 'http', placement: 'header' })).toBe('value_too_short');
    expect(secretValueIssue('bearer x', { kind: 'http', placement: 'bearer' })).toBe('value_bearer_prefix');
    expect(secretValueIssue('bearer ', { kind: 'http', placement: 'bearer' })).toBe('value_too_short');
  });

  it('rejects reserved or malformed header and query names', () => {
    expect(secretParamIssue('bearer', null)).toBeNull();
    expect(secretParamIssue('bearer', undefined)).toBeNull();
    expect(secretParamIssue('bearer', 'X-Api-Key')).toBe('param_not_allowed');
    expect(secretParamIssue('header', 'X-Api-Token')).toBeNull();
    expect(secretParamIssue('header', 'X-API-Key')).toBeNull();
    for (const reserved of [
      'Host',
      'content-length',
      'Content-Type',
      'Cookie',
      'Set-Cookie',
      'Authorization',
      'transfer-encoding',
      'Proxy-Authorization',
      'Sec-Fetch-Mode',
      'User-Agent',
      'Accept',
    ]) {
      expect(secretParamIssue('header', reserved), reserved).toBe('header_reserved');
    }
    for (const bad of ['bad header', 'X:Y', 'a'.repeat(65)]) {
      expect(secretParamIssue('header', bad), bad).toBe('header_name_invalid');
    }
    expect(secretParamIssue('header', '')).toBe('param_missing');
    expect(secretParamIssue('header', null)).toBe('param_missing');
    expect(secretParamIssue('query', 'api_key')).toBeNull();
    for (const bad of ['api key', 'a&b', 'a=b', 'ä', 'a'.repeat(65)]) {
      expect(secretParamIssue('query', bad), bad).toBe('query_name_invalid');
    }
    expect(secretParamIssue('query', undefined)).toBe('param_missing');
    expect(secretParamIssue('query', '')).toBe('param_missing');
  });
});

describe('parseHttpBindingUrl', () => {
  it('normalizes origin and a path prefix that always ends with "/"', () => {
    expect(parseHttpBindingUrl('https://OpenRouter.ai/api/v1')).toEqual({
      origin: 'https://openrouter.ai',
      pathPrefix: '/api/v1/',
    });
    expect(parseHttpBindingUrl(' https://status.example ')).toEqual({
      origin: 'https://status.example',
      pathPrefix: '/',
    });
    expect(parseHttpBindingUrl('https://bücher.example/a/./b/../c/')).toEqual({
      origin: 'https://xn--bcher-kva.example',
      pathPrefix: '/a/c/',
    });
    expect(parseHttpBindingUrl('https://api.example.com:443/x/').origin).toBe('https://api.example.com');
    expect(parseHttpBindingUrl('https://api.example.com/v1/mestá/').pathPrefix).toBe('/v1/mest%C3%A1/');
  });

  it('rejects what a binding cannot be, with a code', () => {
    const cases: Array<[string, string]> = [
      ['not a url', 'url_invalid'],
      ['api.example.com', 'url_invalid'],
      ['ftp://x.example/', 'scheme_not_allowed'],
      ['https://u:p@x.example/', 'credentials_in_url'],
      ['https://u@x.example/', 'credentials_in_url'],
      ['https://x.example/v1?x=1', 'query_or_fragment'],
      ['https://x.example/v1#a', 'query_or_fragment'],
      ['https://x.example/v1?', 'query_or_fragment'],
      ['https://x.example/v1/#', 'query_or_fragment'],
      ['https://x.example/a%2fb/', 'path_unsafe'],
      ['https://x.example/a/..;/b/', 'path_unsafe'],
      ['https://x.example/a/%C0%AE%C0%AE/', 'path_unsafe'],
      ['https://x.example/a／b/', 'path_unsafe'],
      ['https://x.example/a/%zz/', 'path_unsafe'],
      ['https://x.example/a/%00/', 'path_unsafe'],
      [`https://x.example/${'a'.repeat(SECRET_PATH_PREFIX_MAX)}`, 'path_too_long'],
    ];
    for (const [bad, code] of cases) {
      expect(codeOf(bad), bad).toBe(code);
    }
    expect(codeOf(`https://x.example/${'a'.repeat(SECRET_PATH_PREFIX_MAX - 2)}`)).toBeUndefined();
  });

  it('never quotes the input in the error message', () => {
    const canary = 'cnry-0123456789abcdef';
    for (const bad of [
      `https://u:${canary}@x.example/`,
      `https://x.example/v1?key=${canary}`,
      `https://x.example/a%2f${canary}/`,
      `ftp://${canary}.example/`,
      canary,
    ]) {
      try {
        parseHttpBindingUrl(bad);
        expect.unreachable(bad);
      } catch (error) {
        expect(error).toBeInstanceOf(SecretBindingInputError);
        const e = error as SecretBindingInputError;
        expect(e.message).not.toContain(canary);
        expect(e.message).not.toContain('example');
        expect(e.name).toBe('SecretBindingInputError');
        expect(JSON.stringify(Object.entries(e))).not.toContain(canary);
      }
    }
  });

  it('allows http:// only for hosts the caller allowlists', () => {
    expect(codeOf('http://private.lan:3000/')).toBe('plain_http_not_allowed');
    expect(codeOf('http://private.lan:3000/', { allowPlainHttp: () => false })).toBe(
      'plain_http_not_allowed',
    );
    const seen: Array<[string, number]> = [];
    const allowPlainHttp = (host: string, port: number) => {
      seen.push([host, port]);
      return host === 'private.lan' && port === 3000;
    };
    expect(parseHttpBindingUrl('http://private.lan:3000/', { allowPlainHttp })).toEqual({
      origin: 'http://private.lan:3000',
      pathPrefix: '/',
    });
    expect(codeOf('http://private.lan/', { allowPlainHttp })).toBe('plain_http_not_allowed');
    expect(seen).toEqual([
      ['private.lan', 3000],
      ['private.lan', 80],
    ]);
    // IPv6 literals reach the callback without brackets.
    parseHttpBindingUrl('http://[2001:db8::1]:8080/', {
      allowPlainHttp: (host, port) => {
        seen.push([host, port]);
        return true;
      },
    });
    expect(seen.at(-1)).toEqual(['2001:db8::1', 8080]);
  });

  it('takes a non-default https port as part of the origin', () => {
    expect(parseHttpBindingUrl('https://nas.lan:8443/').origin).toBe('https://nas.lan:8443');
  });
});

describe('httpBindingMatches', () => {
  const v1 = BINDING;
  const root = { ...BINDING, pathPrefix: '/' };
  const reason = (b: Parameters<typeof httpBindingMatches>[0], url: string) => {
    const r = httpBindingMatches(b, url);
    return r.ok ? 'ok' : r.reason;
  };

  it('matches the exact origin and anything under the prefix', () => {
    expect(httpBindingMatches(v1, 'https://api.example.com/v1/models')).toEqual({ ok: true });
    expect(httpBindingMatches(v1, 'https://api.example.com/v1')).toEqual({ ok: true });
    expect(httpBindingMatches(v1, 'https://api.example.com/v1/x?y=1')).toEqual({ ok: true });
    expect(reason(v1, 'https://api.example.com:443/v1/orders')).toBe('ok');
    expect(reason(v1, 'https://api.example.com/v1/x?next=https://evil.example/#frag')).toBe('ok');
  });

  it('does not let a trailing-dot or uppercase host pass a binding', () => {
    const b = {
      origin: 'https://api.example.com',
      pathPrefix: '/v1/',
      placement: 'bearer',
      paramName: null,
    } as const;
    expect(httpBindingMatches(b, 'https://api.example.com./v1/x')).toEqual({ ok: false, reason: 'origin' });
    expect(httpBindingMatches(b, 'https://API.example.com/v1/x')).toEqual({ ok: true }); // URL parser normalizes
  });

  it('requires the exact origin', () => {
    for (const url of [
      'https://other.example.com/v1/',
      'https://sub.api.example.com/v1/',
      'https://api.example.com.evil/v1/',
      'http://api.example.com/v1/',
      'https://api.example.com:444/v1/',
      'https://api.example.com./v1/',
      'https://u:p@api.example.com/v1/',
      'https://user@api.example.com/v1/',
      'not a url',
    ]) {
      expect(reason(v1, url), url).toBe('origin');
    }
  });

  it('compares IDN hosts by their punycode form', () => {
    const idn = parseHttpBindingUrl('https://bücher.example/');
    const b = { ...idn, placement: 'bearer', paramName: null } as const;
    expect(reason(b, 'https://BÜCHER.example/list')).toBe('ok');
    expect(reason(b, 'https://xn--bcher-kva.example/list')).toBe('ok');
    expect(reason(b, 'https://bucher.example/list')).toBe('origin');
  });

  it('keeps the scheme as part of the origin', () => {
    const plain = {
      origin: 'http://192.0.2.20:8123',
      pathPrefix: '/api/',
      placement: 'bearer',
      paramName: null,
    } as const;
    expect(reason(plain, 'http://192.0.2.20:8123/api/x')).toBe('ok');
    expect(reason(plain, 'https://192.0.2.20:8123/api/x')).toBe('origin');
  });

  it('requires the path prefix, with "/" as a boundary', () => {
    expect(reason(v1, 'https://api.example.com/v1/')).toBe('ok');
    expect(reason(v1, 'https://api.example.com/v1')).toBe('ok');
    for (const url of [
      'https://api.example.com/v10',
      'https://api.example.com/v10/x',
      'https://api.example.com/v2/',
      'https://api.example.com/',
      // Dot segments, plain or encoded, and backslashes are resolved by the URL parser before the comparison.
      'https://api.example.com/v1/../admin',
      'https://api.example.com/v1/%2e%2e/admin',
      'https://api.example.com/v1/.%2E/admin',
      'https://api.example.com/v1\\..\\admin',
    ]) {
      expect(reason(v1, url), url).toBe('path');
    }
    expect(reason(v1, 'https://api.example.com/v1\\orders')).toBe('ok');
  });

  it('refuses separators a server might decode after the comparison', () => {
    for (const url of [
      'https://api.example.com/v1/..%2fadmin',
      'https://api.example.com/v1/..%2Fadmin',
      'https://api.example.com/v1/..%5cadmin',
      'https://api.example.com/v1/%5cadmin',
      'https://api.example.com/v1/%252e%252e/',
      'https://api.example.com/v1/%252e%252e/admin',
      'https://api.example.com/v1/..;/admin',
      'https://api.example.com/v1/%2e%2e;x/admin',
    ]) {
      expect(reason(v1, url), url).toBe('encoding');
    }
    // With the whole origin allowed there is nothing to escape from.
    expect(reason(root, 'https://api.example.com/a%2fb')).toBe('ok');
  });

  it('refuses non-standard encodings and look-alike separators under a prefix', () => {
    for (const url of [
      'https://api.example.com/v1/%u002e%u002e/admin',
      'https://api.example.com/v1/100%',
      'https://api.example.com/v1/%zz',
      'https://api.example.com/v1/%c0%ae%c0%ae/admin',
      'https://api.example.com/v1/%C0%AE%C0%AE/',
      'https://api.example.com/v1/%c0%af..%c0%afadmin',
      'https://api.example.com/v1/%e0%80%ae%e0%80%ae/admin',
      'https://api.example.com/v1/%f0%80%80%ae',
      'https://api.example.com/v1/%ed%a0%80',
      'https://api.example.com/v1/%ff',
      'https://api.example.com/v1/..%3b/admin',
      'https://api.example.com/v1/..%3B/admin',
      'https://api.example.com/v1/%EF%BC%8E%EF%BC%8E/admin',
      'https://api.example.com/v1/．．/admin',
      'https://api.example.com/v1/..／admin',
      'https://api.example.com/v1/..＼admin',
      'https://api.example.com/v1/｡｡/admin',
      'https://api.example.com/v1/..∕admin',
      'https://api.example.com/v1/%00/admin',
    ]) {
      expect(reason(v1, url), url).toBe('encoding');
    }
    // Ordinary UTF-8 and escapes keep working.
    for (const url of [
      'https://api.example.com/v1/mestá/Žilina/ľščťžýáíé',
      'https://api.example.com/v1/caf%C3%A9/a%20b',
      'https://api.example.com/v1/emoji/%F0%9F%98%80',
      'https://api.example.com/v1/a.b/c..d/.well',
    ]) {
      expect(reason(v1, url), url).toBe('ok');
    }
    expect(reason(root, 'https://api.example.com/%c0%ae')).toBe('ok');
  });

  it('refuses a URL that already carries the secret query parameter', () => {
    const q = { ...BINDING, placement: 'query', paramName: 'api_key' } as const;
    expect(reason(q, 'https://api.example.com/v1/x?city=Oslo')).toBe('ok');
    expect(reason(q, 'https://api.example.com/v1/x?api_key=mine')).toBe('param');
    expect(reason(q, 'https://api.example.com/v1/x?API_KEY=1')).toBe('param');
    expect(reason(q, 'https://api.example.com/v1/x?api%5Fkey=mine')).toBe('param');
    expect(reason({ ...q, placement: 'header' }, 'https://api.example.com/v1/x?api_key=1')).toBe('ok');
  });
});

describe('smtp binding and labels', () => {
  const smtp: SmtpSecretBinding = {
    kind: 'smtp',
    host: 'smtp.example.com',
    port: 587,
    user: 'mailer@example.com',
  };

  it('compares host case-insensitively without a trailing dot, port and user exactly', () => {
    const target = { host: 'smtp.example.com', port: 587, user: 'mailer@example.com' };
    expect(smtpBindingMatches(smtp, { ...target, host: 'SMTP.example.com.' })).toBe(true);
    expect(
      smtpBindingMatches(smtp, { ...target, host: ' smtp.example.com ', user: ' mailer@example.com ' }),
    ).toBe(true);
    expect(smtpBindingMatches(smtp, { ...target, port: 465 })).toBe(false);
    expect(smtpBindingMatches(smtp, { ...target, user: undefined })).toBe(false);
    expect(smtpBindingMatches(smtp, { ...target, user: 'MAILER@example.com' })).toBe(false);
    expect(smtpBindingMatches(smtp, { ...target, host: 'smtp.example.com.evil' })).toBe(false);
    expect(smtpBindingMatches({ ...smtp, user: '' }, { ...target, user: undefined })).toBe(true);
  });

  it('describes bindings and request targets without query strings', () => {
    const http: HttpSecretBinding = { kind: 'http', ...BINDING };
    expect(describeSecretBinding(http)).toBe('http · https://api.example.com/v1/ · bearer');
    expect(
      describeSecretBinding({
        kind: 'http',
        origin: 'https://s.example',
        pathPrefix: '/',
        placement: 'header',
        paramName: 'X-Api-Token',
      }),
    ).toBe('http · https://s.example/ · header X-Api-Token');
    expect(describeSecretBinding(smtp)).toBe('smtp · mailer@example.com@smtp.example.com:587');
    expect(describeRequestTarget('https://x.example/a/b?token=123#f')).toBe('https://x.example/a/b');
    expect(describeRequestTarget('not a url')).toBe('(invalid URL)');
  });
});

describe('issue code lists', () => {
  const unique = (list: readonly string[]): boolean => new Set(list).size === list.length;

  it('exports every issue code as a list', () => {
    const lists = [BINDING_INPUT_ISSUES, SECRET_PARAM_ISSUES, SECRET_VALUE_ISSUES, HTTP_BINDING_MISMATCHES];
    expect(lists.every(unique)).toBe(true);

    const inputs: Record<string, string | undefined> = {
      url_invalid: codeOf('not a url'),
      scheme_not_allowed: codeOf('ftp://api.example.com/'),
      credentials_in_url: codeOf('https://user:pw@api.example.com/'),
      query_or_fragment: codeOf('https://api.example.com/?a=1'),
      plain_http_not_allowed: codeOf('http://api.example.com/'),
      path_unsafe: codeOf('https://api.example.com/a%2fb'),
      path_too_long: codeOf(`https://api.example.com/${'a'.repeat(SECRET_PATH_PREFIX_MAX)}`),
    };
    expect([...BINDING_INPUT_ISSUES].sort()).toEqual(Object.keys(inputs).sort());
    for (const code of BINDING_INPUT_ISSUES) expect(inputs[code]).toBe(code);

    const params: Record<string, string | null> = {
      param_not_allowed: secretParamIssue('bearer', 'X-Name'),
      param_missing: secretParamIssue('header', null),
      header_name_invalid: secretParamIssue('header', 'bad name'),
      header_reserved: secretParamIssue('header', 'Authorization'),
      query_name_invalid: secretParamIssue('query', 'bad name'),
    };
    expect([...SECRET_PARAM_ISSUES].sort()).toEqual(Object.keys(params).sort());
    for (const code of SECRET_PARAM_ISSUES) expect(params[code]).toBe(code);

    const http = { kind: 'http', placement: 'bearer' } as const;
    const values: Record<string, string | null> = {
      value_empty: secretValueIssue('', http),
      value_too_long: secretValueIssue('a'.repeat(SECRET_VALUE_MAX + 1), http),
      value_too_short: secretValueIssue('short', http),
      value_control_chars: secretValueIssue('abcdefgh\u0001', http),
      value_not_printable_ascii: secretValueIssue('abcdefghé', http),
      value_bearer_prefix: secretValueIssue('Bearer abcdefgh', http),
    };
    expect([...SECRET_VALUE_ISSUES].sort()).toEqual(Object.keys(values).sort());
    for (const code of SECRET_VALUE_ISSUES) expect(values[code]).toBe(code);

    const query = { ...BINDING, placement: 'query', paramName: 'api_key' } as const;
    const reason = (b: Parameters<typeof httpBindingMatches>[0], url: string): string | undefined => {
      const r = httpBindingMatches(b, url);
      return r.ok ? undefined : r.reason;
    };
    const mismatches: Record<string, string | undefined> = {
      origin: reason(BINDING, 'https://other.example.com/v1/x'),
      path: reason(BINDING, 'https://api.example.com/v2/x'),
      encoding: reason(BINDING, 'https://api.example.com/v1/a%2fb'),
      param: reason(query, 'https://api.example.com/v1/x?api_key=1'),
    };
    expect([...HTTP_BINDING_MISMATCHES].sort()).toEqual(Object.keys(mismatches).sort());
    for (const code of HTTP_BINDING_MISMATCHES) expect(mismatches[code]).toBe(code);
  });
});
