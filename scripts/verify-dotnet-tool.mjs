import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [feedPath, rid] = process.argv.slice(2);
if (!feedPath || !rid) throw new Error('NuGet feed path or URL and expected RID are required');

const feed = feedPath.startsWith('https://') ? feedPath : resolve(feedPath);
const version = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;
const cwd = mkdtempSync(join(tmpdir(), 'uno dotnet tool '));
const packages = join(cwd, 'packages');
const template = join(cwd, '.env.secrets-template');
const environment = {
  ...process.env,
  DOTNET_CLI_HOME: join(cwd, 'dotnet home'),
  DOTNET_CLI_TELEMETRY_OPTOUT: '1',
  DOTNET_NOLOGO: '1',
  NUGET_HTTP_CACHE_PATH: join(cwd, 'http cache'),
  NUGET_PACKAGES: packages,
  UNO_TEMPLATE: template,
};

function dotnet(args, status = 0) {
  const result = spawnSync('dotnet', args, { cwd, env: environment, encoding: 'utf8' });
  if (result.error) throw result.error;
  assert.equal(result.status, status, `${result.stdout}\n${result.stderr}`);
  return result.stdout.trim();
}

try {
  const config = join(cwd, 'NuGet.Config');
  writeFileSync(
    config,
    `<configuration><packageSources><clear /></packageSources></configuration>`,
  );
  dotnet(['nuget', 'add', 'source', feed, '--name', 'uno', '--configfile', config]);
  mkdirSync(join(cwd, '.config'));
  writeFileSync(
    join(cwd, '.config', 'dotnet-tools.json'),
    JSON.stringify({
      version: 1,
      isRoot: true,
      tools: { 'cntryl.uno': { version, commands: ['uno'] } },
    }),
  );
  dotnet(['tool', 'restore', '--configfile', config]);
  const executable = rid.startsWith('win-') ? 'uno.exe' : 'uno';
  const installed = join(
    packages,
    `cntryl.uno.${rid}`,
    version,
    'tools',
    'net10.0',
    rid,
    executable,
  );
  assert.ok(existsSync(installed), `tool restore did not install the ${rid} binary`);
  assert.equal(dotnet(['tool', 'run', 'uno', '--version']), `uno ${version}`);

  writeFileSync(template, '# Empty smoke-test template\n');
  assert.equal(dotnet(['tool', 'run', 'uno', 'check']), 'template valid: 0 mappings');

  const project = 'Sample App.csproj';
  const sdkMajor = dotnet(['--version']).split('.')[0];
  writeFileSync(
    join(cwd, project),
    `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net${sdkMajor}.0</TargetFramework></PropertyGroup></Project>`,
  );
  writeFileSync(join(cwd, 'Program.cs'), 'return args is ["two words", "", "--probe"] ? 47 : 1;\n');
  dotnet(['build', project]);
  dotnet(
    [
      'tool',
      'run',
      'uno',
      '--',
      'run',
      '--',
      'dotnet',
      'run',
      '--no-build',
      '--project',
      project,
      '--',
      'two words',
      '',
      '--probe',
    ],
    47,
  );
  assert.equal(existsSync(join(cwd, '.env.secrets')), false);
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
