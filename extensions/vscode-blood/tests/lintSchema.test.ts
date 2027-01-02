import { afterAll, expect, test } from 'bun:test';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import schema from '../schemas/blood-lint.schema.json';
import { findBinary, isOlderThan } from '../src/binary';
import { runProcess } from '../src/process';
import findings from './fixtures/lint/findings.json';

const [known] = schema.properties.allow.items.anyOf;
const rules = known?.enum ?? [];
/** The first versions with the rules that Blood 0.0.20 does not have. */
const ADDED: Readonly<Record<string, string>> = {
  bare_interp_access: '0.0.21',
  diverging_binary_operand: '0.0.23',
  cache_key_domain_literal: '0.0.24',
  cache_key_duplicate_domain: '0.0.24',
  cache_key_push_str_in_hash: '0.0.24',
  cache_key_raw_blake3: '0.0.24',
  cache_key_silent_some_pack: '0.0.24',
  cache_key_sort_in_hash: '0.0.24',
  cache_key_truncated_digest: '0.0.24',
  cache_key_zero_hash_in_hash: '0.0.24',
  default_boilerplate: '0.0.29',
  enum_none_variant: '0.0.29',
  forwarding_twin: '0.0.29',
  into_param_order: '0.0.29',
  lex_try_parse: '0.0.29',
  mixed_namespace_dir: '0.0.29',
  multi_namespace_file: '0.0.29',
  omitted_default_field: '0.0.29',
  result_str_return: '0.0.29',
  retired_codename_prefix: '0.0.29',
  shared_core_fan_in: '0.0.29',
  str_to_bytes_forwarder: '0.0.29',
  too_many_params: '0.0.29',
  trivial_alias: '0.0.29',
  trivial_is_predicate: '0.0.29',
};
/** The first version that refuses keys it does not know. */
const REFUSES_KEYS = '0.0.24';
/** The first version that knows `blood_repo`. */
const BLOOD_REPO = '0.0.27';

test('every rule has its own description', () => {
  // VS Code pairs the two lists by position.
  expect(known?.markdownEnumDescriptions).toHaveLength(rules.length);
  expect(new Set(known?.markdownEnumDescriptions).size).toBe(rules.length);
});

test('the schema knows the rules that Blood reports', () => {
  for (const { rule } of findings.findings) expect(rules).toContain(rule);
});

const lookup = await findBinary('');
const binary = lookup._tag === 'Found' ? lookup.binary : undefined;
const root = await realpath(await mkdtemp(join(tmpdir(), 'blood-schema-')));
afterAll(() => rm(root, { force: true, recursive: true }));

test.skipIf(binary === undefined)(
  'Blood accepts settings with everything that the schema has',
  async () => {
    if (binary === undefined) return;
    const lint = async (settings: unknown): Promise<unknown> => {
      await writeFile(join(root, 'blood-lint.json'), JSON.stringify(settings));
      return runProcess(
        binary.path,
        ['lint', '--no-color', '--db', join(root, 'db')],
        { cwd: root, timeoutMs: 60_000 },
      );
    };
    await writeFile(join(root, 'package.blood'), 'Package { name: "app" }\n');
    await writeFile(
      join(root, 'main.blood'),
      'namespace app\n\nfn main() {}\n',
    );
    const settings = {
      allow: rules.filter(
        (rule) => !isOlderThan(binary.version, ADDED[rule] ?? '0'),
      ),
      affine: ['app.Cursor'],
      lexicon: true,
      cache_keys: false,
      ...(isOlderThan(binary.version, BLOOD_REPO) ? {} : { blood_repo: false }),
    };
    const keys = [
      '$schema',
      ...Object.keys(settings),
      ...(isOlderThan(binary.version, BLOOD_REPO) ? ['blood_repo'] : []),
    ];
    expect(keys).toEqual(Object.keys(schema.properties));
    expect(await lint(settings)).toMatchObject({ _tag: 'Exited', code: 0 });
    // The schema calls this key deprecated, because of the newer versions.
    expect(await lint({ $schema: 'any' })).toMatchObject({
      _tag: 'Exited',
      code: isOlderThan(binary.version, REFUSES_KEYS) ? 0 : 2,
    });
    // Blood does check the names, so the result above means something.
    expect(await lint({ allow: ['no_such_rule'] })).not.toMatchObject({
      code: 0,
    });
  },
  130_000,
);
