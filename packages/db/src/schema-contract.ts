export type MigrationRecord = {
  migration_name: string;
  checksum: string;
  finished_at: Date | null;
  rolled_back_at: Date | null;
};

export const allowedPendingDestructiveMigrations = new Set([
  '20260806_0002_remove_organization_key_custody',
]);

// Every committed migration after the reviewed production baseline is required
// by this API image. TC-488 is intentionally absent: it is a separately
// authorized destructive custody cutover, not a prerequisite for this image
// to serve traffic safely.
export const requiredRuntimeMigrationChecksums = new Map<string, string>([
  ['20260714_origin_main_schema_catchup', '0d55069dce6b6d51b42ab95bd813a8698261d4de32e64a0c702f4d4a17263a09'],
  ['20260714_zz_origin_main_db_push_reconciliation', '3dc6bb4976ed50b384ce4d6e48994c5838a3e22169ae42e7b1e366f34da9922c'],
  ['20260715_0001_managed_accounts_phase_a_fix', '0598d6bc6d494313ed2f1871039695097f0ef7a252ce996bdcf32561ac3e6c01'],
  ['20260715_0002_managed_accounts_registration_api', '56eeb606148140022a99a1b9c34f26e0b1842c854f0dee58549aa8cbb99220a0'],
  ['20260715_0003_managed_accounts_eject_api', '050a631b72c912bcafcdc532304aa1fbd7c4ca64c36059797a8dda21c46af601'],
  ['20260715_0004_managed_accounts_webhooks', '25da0b570f7d20574de853e1e6588e7159a2b42338f3c249eee531ef4a13e1c7'],
  ['20260720_0001_tenant_managed_email_accounts', '96bbe8f209578c073a0860022967ffbfe6640096a0b3dc01ea0f4d0dbe0899d4'],
  ['20260720_0002_management_credential_default', 'a18f445021e43ceb45fe5069aa8b8f3759bbc28d96864f54ba48f98673308ce1'],
  ['20260720_0003_tenant_managed_account_guard_fixes', '805ca8e03eafb136775433b015b11703e309c911ddf328972674f8d815ce8883'],
  ['20260720_0004_drop_registration_intent', 'a4bf0d3159ddd9654979c7ba2da7982614de9ef1963ae1bd2beaf336f1c890e8'],
  ['20260721_0001_better_auth_1_6_oauth_refresh_tokens', '2ac646166417ddd1996e393b07a2c32596a8b77c3c80670b60e60565bf56988a'],
  ['20260728_0001_oauth_tenant_lifecycle_guard', 'f14cb9c5e0660c9b81e61382bba6cada2c818b37563504c120fb61ddedbed377'],
  ['20260728_0002_coordinationos_session_grants', 'a7f7d2370105a2c5b36ffda72abda130dfe2aa3e7a15066014cbbcf802a02c27'],
  ['20260730_0001_oauth_client_tinycloud_session_policy', 'fdf337855fc77fe7fefa406353a12145d3e0a6bcb17f3b8f1ad8b176ebd5de43'],
  ['20260731051724_add_nostr_keys_and_grants', 'bd85ec78c8101b2aa689951a758ea8a880511adf1303296fe4bd63dc629d73c2'],
  ['20260805_0001_canonical_tinycloud_key', '65b81dce28ab9dc8847defa78f986abe000243cfd027879238f55efee825cfae'],
  ['20260805_0002_tinycloud_manage_key_app_preferences', '035b642532adfc98351141a578ff675c5f67fbde41da6e208e8d3bbbc336d972'],
  ['20260805_0003_tinycloud_manage_key_global_preference', '4cf2225e80626f98b826225fbed45f6166b10ec7c3999dcb7b272ae2da06ab0e'],
  ['20260806_0001_tinycloud_manage_key_lifecycle', '2ae19ab7c9267d704d17578c8613c17b737d1706acc0b2e48dd3f4a4661d35bd'],
  ['20260814_0001_share_device_authorization', '81bc814a59b2d7604c5d40490e1c96290a7532b70751c60b44b60e3e4b1e199a'],
  ['20261005_0001_delegation_code_broker', 'cc7dcc5365251f6b7c14caf38a892c998a28eb7c998531b7c3b669f4744744df'],
  ['20261007_0001_tinycloud_native_foundation', '09bd49921bb76911d9218f20866c88f47bcd88552bffec1b124d71e571ef9a02'],
  ['20261007_0002_native_preparation_host', '32b154ed94aeda7c3e40d8392ea3bc118b83b890c6843b9b9f9be34ce2d20bc8'],
  ['20261007_0003_tinycloud_native_token_guard', 'ba9ff8dc9183b12ff39786bdf565d70921c33da6e4865d27ab4cc13591c3b1ff'],
  ['20261012_0001_signin_polish_hints_branding', 'd09960dda6ae76472c61629283b4030131d47b5f0f5cd7d79a3d02c0c5bf0e96'],
  ['20261012_0002_native_session_proof_jti', 'e3b40f3045fbc715556496226d8b60b7eca318fe58df4ba45392665bfd88ff6b'],
  ['20261015_0001_google_link_step_up', '4848695c2de0e91f66e9e05e4ffa9537bfb62685cc37a925db121d1e7c3c0c4c'],
  ['20261015_0002_apple_social_identity', '5d98152596b3d2bc66dedad4128e77100cc056cefb7ca33d466a1f74c7cea8ba'],
  ['20261015_0003_apple_social_continuation', '52ade4b7b47f44a4ee4638cb33a28fc56a54856801b44b65c4e3dc3eb2beb953'],
  ['20261016_0001_prepared_siwe_handoff', '645d931e10dbd068da7f7243dcbe995f1af6f0e339b98d082264c8153bfec9ec'],
  ['20261019_0001_app_sign_in_day', 'a2f56caea9cd46aebccfb4d369e0223cf8338d07ac685a0dce145b4c3c90bb29'],
  ['20261021_0001_org_key_custody', '902d5c9c93913bfa55ed6eed1aae59ea386161b3ab53035c1b33844c97fb6e80'],
  ['20261021_0001_tinycloud_bootstrap_sweep_attempts', '905d0105d5b97e75d8855f30cd7e35e80d8034e7ee3051402f81d1efc1bf5edd'],
  ['20261021_0002_org_key_sign_challenges', 'b9fc9c7cd31f2a948a2c213c66a53ab5b15b5375cab005380d9d81d9dce3a8f1'],
  ['20261026_0001_revoked_access_token', 'a57958f43b7d1c28c25b38ef358a5392e4b7f9ecf78a979b2c86c8027bd53a30'],
  ['20261028_0001_approval_request_results', 'c1d45c495e46e7eaf8a3bb92c06802437c34ca2f63c47d63e2550190b1d8ed8f'],
  ['20261029_0001_org_registration_proofs', '993884374d0c7b95f50edcff1b683aa9f5ba9fde236e4bdef862b34a25fc9081'],
  ['20261103_0001_delegation_code_claim', 'de705f548d9ffd6bc6a0d669f1156874258f31cc2d3e3584dbf0b49e5b40d992'],
  ['20261103_0002_approval_request_denied', '87d5205193ef11fc87a52325ff703cc9fc14dcec3c2a81ac71408ea5709bfce8'],
  ['20261109_0001_approval_request_approving', '59d59bc76994122d54d3d4564002cab2b01fecf194a12ee688f277b41c90fa6b'],
  ['20261110_0001_apple_notifications', '431fea91f3c4ed37c4a7efef982fc5b88e7dc396bdc9b49633366c7da64fd4ba'],
  ['20261111_0001_reviewer_accounts', '11196b6dd808c535f5ad66f7a92aff85a12afcd47004e279bc42bbc9d9fa7cf2'],
  ['20261111_0002_reviewer_apple', '60d1032a0ef4805e61101fdfb345b3c6ba8fd395110cf2bdbbb0b1573455d56a'],
  ['20261110_0002_passkey_enrolment_provenance', '9123f0159b8d5341a737f665dcd6f3853b80a70e21562163f04c611e11d6c388'],
  ['20261113_0001_approval_request_renewal', '1168755d777b50a32bdc33b6e3b8af5e5838527d9bf2f9edf071fc6923954bd8'],
  ['20261113_0002_renewal_lease', '2dd0af909a1d9660a44e392eb1a0efdec46b5b7d83041ba1da7fe8cd6713d18f'],
  ['20261113_0003_renewal_lease_reservation', 'b9463cc0c23648dbc22b97ebfcd35b415be99da6cc6f6ab8422a46e367b76ce0'],
  ['20261118_0001_terms_acceptance', 'a2535be69867c0a4c138233c22b2bfae7eda5d950c7d5c22138e25ba6efc3e7c'],
  ['20261119_0001_terms_acceptance_no_delete', 'ea98e5b306af38dfb0145ba915ea38ab6bf8e53a52744fc3039d17964ab807c4'],
  ['20261119_0002_passkey_approval_mode', 'a6e0a4dd2351b7bdddf94013b3340db1ba118f6f2fa0e3b82f58b528e371ba78'],
  ['20261121_0001_native_stepup', 'e83cdd1c6296344b0d3df1559c40dbb9381faaff8e167f98486f27d0551bde3b'],
  ['20261121_0002_native_request_kind', '22823dfea36b42f7ffcfc5da0d333340ed025316e68a95c39f63821181022c23'],
  ['20261121_0003_native_withdraw_stepup_tokens', '0058b9b249016025ce123121ee48ffad03241060d6c708100f9958dd8179cf48'],
  ['20261121_0004_native_stepup_delegation', '71c7f4491f6e63320acb9ef34c76ff54ec0bce2e880764e725b3500fa9c0e6bb'],
  ['20261121_0005_native_approval_passkey_method', '450234c3f53249bd91b0f9d92823d24cd377458e1db114a503c08fe588ccf76e'],
  ['20261122_0001_terms_acceptance_embed_audit', 'b57be1d1b87aca2d43ae5b0447d9a2f6bf7bd840b48a2cd8fc0e0b638897dea1'],
  ['20261123_0001_native_standing_renewal', 'd393544e72a00e8644c9cb044f165fc18be56f5e84fd5b21f189d87a7ed0fbbf'],
  ['20261124_0002_tinycloud_bootstrap_authority', '1dc898a4ffa69aa926fcbd197f00e4543cd9d5afc13c8772f3b3e71386bbb44e'],
  ['20261125_0001_account_setup_request', '4e7aa3d81c35c67126bb04a733eba0e47a9679aeeec9b6330fb824da68a41cee'],
  ['20261125_0002_bootstrap_authority_account_setup', '585f1528893926937e54c73055d96cff060b6e9e82bbb3a67c6066403e7c76a8'],
  ['20261129_0001_account_setup_custom_placement', 'ed6e011290d985352b93275603727ae377fae551f9a81e2a4e770181ad58afd2'],
  ['20261130_0001_native_approval_passkey_unsupported_runtime', '310f3a60cd292dbb037ac074134b44c2893868b23e36aa381cb02f3c44cc07e3'],
  ['20261204_0001_passkey_approval_default_never', 'f8fd5bd541a4a727e8d502609f8920cc9663f845b2072fb905a098b6b3f8356e'],
  ['20261206_0001_better_auth_1_7_oauth_schema', 'f9795f8363adf2ed7e8f576a973dc4de0093ea790532397433a484be111cd46d'],
  ['20261206_0002_key_export_timelock_2fa', '70aa305da002823b595138d1dcc8096843ec3a96e1d5c9ebc0c1df5668c0f0bb'],
  ['20261206_0003_bootstrap_authority_openkey_account', 'be0a4bfb71c4beda0a44b156ef14983913ccc6de525ebda9c62b031102d216b4'],
  ['20261206_0004_biometric_consent_record', 'daefb8b6081cc4893b5bf0e61d4d3e3cbbdf7b47c8bc2928cb4fe539d809de07'],
  ['20261209_0001_biometric_requester_principal', '9e71053c63a3e0a1503bfa483e0b6d8cca9d07edd72d14fbd8176486c0aa166f'],
  ['20261210_0001_biometric_storage_host', 'ce962ff6d1d708ec948f086d01a0c332ce7d4960cdc9afdca6dc7ce57a4749fd'],
  ['20261210_0002_biometric_session_grant', '00091c854e4177b00c55e7ef32b9aa1ce0be5cd15824702925e3ac4afad2c179'],
  ['20261210_0003_biometric_template_store_failed', 'e2dacfc8bb69244cc8ccbd8419413e9039361c2667dccb4bf8d45772d6a82472'],
  ['20261211_0001_org_key_k2b_admins_and_signing', '35bbcec43c303149366a3c4b16470979994081a73db4c233953121b9922040ce'],
  ['20261212_0001_sweep_lease', 'b7e0d4879e059faf98015a7b6d2172b99292189215a4792c7722fb2f86ced227'],
  ['20261214_0001_space_registration_request', 'eb897bd4c1d7ad744fc48e09f66b969e00f5df34b7863780e97c4e4e2b9c9599'],
  ['20261215_0001_biometric_family_consent', '8cd9e1aaed661721ba8fa01b733b4736a700061037c5b2e1529993820a74aa8a'],
  ['20261218_0001_approval_step_up_session_trust', 'fe4100bb158fd6d45b9ec927d6b1ddc496240be2946b8bc2bba8f9019d93a3fc'],
  ['20261218_0001_org_registration_intents', '017417643d1288fe11d52a5d8a48d4babc6488b256e13174f42765d8fb1d87aa'],
  ['20261221_0001_oauth_access_token_authorization_code_index', '6635038f6703b856edfbea5f058419842f1258b607a1cdb28c1b97f5b8d7cf51'],
  ['20261221_0002_oauth_refresh_token_authorization_code_index', 'dc2503a231e9a710efc038ae342de19a4471ec3419b7b18a6a1620cd3a043e7d'],
  ['20261222_0001_org_group_terms_acceptance', '9124a26f9968b96ce199eb29aa7c1891dba8198ca81ff246c757d18545af0e7e'],
  ['20261223_0001_mcp_connection', '5e06894b76745d929800ba5d71c3a8fb08faa8edff8a873719b34490d4c999c5'],
  ['20261223_0002_mcp_oauth_grant', '4d88b57f4312951a0cb4524755f6c9ef6fb8e7721983df77463cc1c795f4e140'],
]);

export type SchemaContractDatabase = {
  $queryRawUnsafe<T>(query: string, ...values: string[]): Promise<T>;
};

export type SchemaContractResult =
  | { ready: true }
  | { ready: false; reason: 'migration-missing' | 'migration-unfinished' | 'migration-rolled-back' | 'migration-checksum-mismatch' | 'migration-query-failed' };

export async function checkRuntimeSchemaContract(
  database: SchemaContractDatabase,
): Promise<SchemaContractResult> {
  let migrations: MigrationRecord[];
  try {
    const names = [...requiredRuntimeMigrationChecksums.keys()];
    const placeholders = names.map((_, index) => `$${index + 1}`).join(', ');
    migrations = await database.$queryRawUnsafe<MigrationRecord[]>(
      `SELECT migration_name, checksum, finished_at, rolled_back_at FROM "_prisma_migrations" WHERE migration_name IN (${placeholders})`,
      ...names,
    );
  } catch {
    return { ready: false, reason: 'migration-query-failed' };
  }

  for (const [name, checksum] of requiredRuntimeMigrationChecksums) {
    const records = migrations.filter((candidate) => candidate.migration_name === name);
    if (records.length === 0) return { ready: false, reason: 'migration-missing' };

    // Prisma can retain more than one row after an interrupted attempt and a
    // later retry. Do not let an unordered query hide the failed attempt.
    for (const migration of records) {
      if (!migration.finished_at) return { ready: false, reason: 'migration-unfinished' };
      if (migration.rolled_back_at) return { ready: false, reason: 'migration-rolled-back' };
      if (migration.checksum !== checksum) return { ready: false, reason: 'migration-checksum-mismatch' };
    }
  }

  return { ready: true };
}
