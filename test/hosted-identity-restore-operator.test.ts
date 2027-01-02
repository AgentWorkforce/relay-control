import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import ts from 'typescript';
import { hostedRestoreRemote, HostedRestoreError } from '../src/mcp/hosted-identity-restore.js';
import { workspaceAssistants } from '../src/assistants/directory.js';
import { assistantSetup } from './support/assistants.js';

test('restore transport refuses unencrypted or credential-bearing origins before any request', () => {
  for (const origin of ['http://fixture.invalid', 'https://user:password@fixture.invalid', 'https://fixture.invalid/?key=value', 'https://fixture.invalid/#value', 'invalid']) {
    assert.throws(() => hostedRestoreRemote(origin,'unused-fixture-key'), error => error instanceof HostedRestoreError && error.code === 'remote_https_required');
  }
  assert.ok(hostedRestoreRemote('https://fixture.invalid','unused-fixture-key'));
});

test('a compiled CLI cannot claim the checked-out source approval or open a database', async t => {
  const temporary = await mkdtemp(join(tmpdir(),'restore-cli-'));
  t.after(()=>rm(temporary,{recursive:true,force:true}));
  const sourcePath = resolve('src/hosted-identity-restore-cli.ts');
  const source = (await readFile(sourcePath,'utf8')).replace(/from "\.\/([^\"]+)\.js"/g,
    (_,path:string)=>`from "${pathToFileURL(resolve('src',path+'.ts')).href}"`);
  const compiled = ts.transpileModule(source, {compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
  const entry = join(temporary,'hosted-identity-restore-cli.mjs');
  await writeFile(entry,compiled);
  const result = spawnSync(process.execPath,['--import','tsx',entry,'apply','--approval-link','https://approval.invalid/review','--approved-head','0'.repeat(40)],
    {encoding:'utf8',env:{PATH:process.env.PATH,NODE_NO_WARNINGS:'1'}});
  assert.equal(result.status,1);
  assert.equal(JSON.parse(result.stderr.trim()).code,'reviewed_source_required');
  assert.equal(result.stdout,'');
});

test('assistant selection and binding resolution exclude temporary restore reservations',async t=>{
  const f=await assistantSetup(t), identity=await f.assistant('dot','restored-fixture');
  const owner={userId:f.env.ownerId,workspaceId:f.env.workspaceId,organizationId:f.env.orgId};
  const hosted=f.hosted();
  const before=await hosted.choices(owner);
  const binding=before.choices.find(row=>row.bindingId===identity.bindingId);
  assert.ok(binding, 'real chat is initially eligible');
  await f.env.database.query("UPDATE mcp_chat_identities SET session_hash='restore:operation:0' WHERE id=$1",[identity.bindingId]);
  assert.deepEqual(await hosted.choices(owner),{choices:[],unavailable:[]});
  let opened=false;
  const resolveBinding=workspaceAssistants(f.env.database,f.env.origin,{owner:async()=>owner,inbox:async()=>{opened=true;throw new Error('No inbox should open');}});
  await assert.rejects(resolveBinding({organizationId:'fixture',userId:'fixture'},binding),/Assistant unavailable/);
  assert.equal(opened,false);
});


test('restore CLI classifies missing and malformed approval links before opening a database',()=>{
  for(const mode of ['apply','cancel']) for(const args of [[],['--approval-link','not-a-url']]) {
    const result=spawnSync(process.execPath,['--import','tsx','src/hosted-identity-restore-cli.ts',mode,...args],
      {encoding:'utf8',env:{PATH:process.env.PATH,NODE_NO_WARNINGS:'1'}});
    assert.equal(result.status,1);
    assert.equal(JSON.parse(result.stderr.trim()).code,'approval_reference_required');
    assert.equal(result.stdout,'');
  }
});
