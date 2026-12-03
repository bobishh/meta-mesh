use super::*;

pub(crate) const LEGACY_FIXTURE_POLICY: HistoryPolicyVersions<'static> = HistoryPolicyVersions {
    current: "mesh-causal-admission@4",
    compatible: &[],
};

pub(crate) fn prepare_fixture_history(
    source: CausalAdmissionInput,
    signer: HistoryPreparationSigner,
) -> Result<VerifiedHistoryPreparation, String> {
    prepare_workspace_history_with_content(
        source,
        signer,
        None,
        LEGACY_FIXTURE_POLICY,
        &mut ApplicationContent(&mut |_| Ok(())),
    )
}
