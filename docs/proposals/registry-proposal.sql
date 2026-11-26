-- PROPOSAL ONLY — NOT APPLIED. Requires founder review (production authorization registry).
-- Target: F1r3srp3nt/hakmicapitalgroup (ERP App Access). Follows the convention of
-- docs/hcg-server/registry-review.sql in that repository.
--
-- Registers HCG UEM as a PLANNED product and catalogues its administrative features DISABLED.
-- Nothing is granted or activated: eco_check_access returns product_unavailable for 'planned'
-- products and feature_unavailable for disabled features, so HCG UEM stays fail-closed until the
-- founder separately (1) moves the product to an active lifecycle, (2) enables chosen features and
-- (3) grants them to named people via eco_member_feature_grants (access_class 'operational' requires
-- an explicit per-member grant even inside licensed organisations, see 0083:65).
--
-- Rollback: DELETE FROM public.app_features WHERE application_id = (SELECT id FROM public.app_applications WHERE product_id='hcg.uem');
--           DELETE FROM public.app_applications WHERE product_id='hcg.uem';
DO $$
DECLARE _uem uuid;
BEGIN
  INSERT INTO public.app_applications(product_id, name, lifecycle_status)
  VALUES ('hcg.uem', 'HCG UEM', 'planned')
  ON CONFLICT (product_id) DO NOTHING;
  SELECT id INTO STRICT _uem FROM public.app_applications WHERE product_id = 'hcg.uem';

  INSERT INTO public.app_features(application_id, feature_key, display_name, description, category,
                                  enabled, implementation_status, access_class)
  VALUES
    (_uem, 'uem.devices.read',       'UEM: review devices',                 'Read registry, approvals, sessions, governance', 'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.audit.read',         'UEM: read audit vault',               'Read and verify the HCG UEM audit chain',        'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.enrollment.manage',  'UEM: manage enrollment codes',        'Issue and revoke one-time enrollment codes',     'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.approvals.decide',   'UEM: decide approvals',               'Independent approval of trust changes',          'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.devices.lifecycle',  'UEM: suspend/quarantine/revoke',      'Device lifecycle administration',                'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.devices.assign',     'UEM: assign devices',                 'Owner, organisation and group assignment',       'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.trust.propose',      'UEM: propose classifications',        'Propose device trust classification changes',    'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.permissions.manage', 'UEM: device permissions',             'Grant/restrict device-specific capabilities',    'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.credentials.manage', 'UEM: device credentials',             'Revoke credentials, confirm hardware keys',      'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.posture.confirm',    'UEM: confirm posture',                'Record administrator-confirmed posture',         'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.policy.propose',     'UEM: propose catalog/policy changes', 'Propose trust catalog and policy changes',       'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.emergency.activate', 'UEM: activate emergency restriction', 'Remove access during an incident',               'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.emergency.lift',     'UEM: lift emergency restriction',     'Restore access after an incident',               'Endpoint Management', false, 'planned', 'operational'),
    (_uem, 'uem.recovery.manage',    'UEM: device recovery',                'Request approved credential recovery',           'Endpoint Management', false, 'planned', 'operational')
  ON CONFLICT (application_id, feature_key) DO NOTHING;
END $$;

-- NOT proposed here (separate decisions):
--  * OAuth client registration for the HCG UEM macOS client (managed auth provider + eco_app_oauth_review).
--  * Any grant, licence or founder-access row.
--  * Any change to eco_check_access, roles or the website login.
--  * Device/asset tables in ERP (HCG UEM keeps the registry; ERP linkage is a later, separate design).
