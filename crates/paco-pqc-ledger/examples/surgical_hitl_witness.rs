//! Deterministic surgical HITL witness. One SLH-DSA-SHA2-128f signature.
use fips205::slh_dsa_sha2_128f;
use fips205::traits::SerDes;
use paco_pqc_ledger::{
    build_surgical_hitl_epoch, hex_encode, seal_epoch_fips205, verify_epoch_fips205, EPOCH_DOMAIN,
    MAX_PQC_EPOCHS, PQC_HEADROOM_BYTES, PQC_USED_BYTES, RAW_FRAME_CAPACITY, RAW_FRAME_REMAINDER,
    SEALED_EPOCH,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut scenario = "surgical-hitl-revoke".to_string();
    let mut out = "witness-out/aroe.ls01.report.v10-pqc.json".to_string();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--scenario" => {
                scenario = args.next().unwrap_or(scenario);
            }
            "--out" => {
                out = args.next().unwrap_or(out);
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }
    if scenario != "surgical-hitl-revoke" {
        eprintln!("unsupported scenario: {scenario}");
        return ExitCode::from(2);
    }

    // Reproducible witness seed. Not a device PUF and not a production key.
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(b"PACO-LS01-v1.13\0");
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut key_material = [0u8; 48];
    // fips205 draws its own keygen randomness; we still pin the RNG stream.
    rng.fill_bytes(&mut key_material);

    let (pk, sk) = slh_dsa_sha2_128f::try_keygen_with_rng(&mut rng).expect("FIPS 205 keygen");
    let sk_bytes = sk.into_bytes();
    let pk_bytes = pk.into_bytes();

    let frames = build_surgical_hitl_epoch();
    let sealed = seal_epoch_fips205(0, &frames, &sk_bytes, &pk_bytes).expect("seal epoch");
    verify_epoch_fips205(&sealed).expect("verify epoch");

    let mut proceed = 0u64;
    let mut revoke = 0u64;
    let mut copper = 0u64;
    let mut photonic = 0u64;
    for frame in &frames {
        match frame.status_control & 0b11 {
            0b10 => proceed += 1,
            0b11 => revoke += 1,
            _ => {}
        }
        if frame.status_control & 0x04 == 0 {
            copper += 1;
        } else {
            photonic += 1;
        }
    }

    let body = format!(
        concat!(
            "{{\n",
            "  \"schema\": \"aroe.ls01.report.v10-pqc\",\n",
            "  \"product\": \"PACO\",\n",
            "  \"designation\": \"LS-01\",\n",
            "  \"version\": \"1.13.0\",\n",
            "  \"scenario\": \"{scenario}\",\n",
            "  \"kernel\": \"stage-1-host-witness\",\n",
            "  \"dataMovement\": 0,\n",
            "  \"energy\": {{\n",
            "    \"acquisitionClass\": \"MODELLED\",\n",
            "    \"watts\": \"0.005\",\n",
            "    \"joules\": \"0.00512\"\n",
            "  }},\n",
            "  \"epochFrames\": {frames},\n",
            "  \"tripwireBit871Count\": {trip},\n",
            "  \"authorityCounts\": {{\"execute\": 0, \"pause\": 0, \"proceed\": {proceed}, \"revoke\": {revoke}}},\n",
            "  \"interconnect\": {{\"copper\": {copper}, \"photonic\": {photonic}, \"radio\": 0}},\n",
            "  \"recorder\": {{\n",
            "    \"maxBytes\": 52428800,\n",
            "    \"sealedEpochBytes\": {sealed_bytes},\n",
            "    \"maxEpochs\": {max_epochs},\n",
            "    \"usedBytes\": {used},\n",
            "    \"headroomBytes\": {head},\n",
            "    \"rawFrameCapacity\": {raw},\n",
            "    \"rawRemainderBytes\": {rem}\n",
            "  }},\n",
            "  \"merkleRootSha256\": \"{root}\",\n",
            "  \"epochDomain\": \"{domain}\",\n",
            "  \"slhDsa\": {{\n",
            "    \"parameterSet\": \"SLH-DSA-SHA2-128f\",\n",
            "    \"hedged\": false,\n",
            "    \"signatureBytes\": {sig_len},\n",
            "    \"publicKeyHex\": \"{pk}\",\n",
            "    \"signatureHex\": \"{sig}\",\n",
            "    \"verified\": true\n",
            "  }},\n",
            "  \"slhDsaSignatureBytes\": {sig_len},\n",
            "  \"digest\": \"{root}\"\n",
            "}}\n"
        ),
        scenario = scenario,
        frames = sealed.frames.len(),
        trip = sealed.tripwire_count,
        proceed = proceed,
        revoke = revoke,
        copper = copper,
        photonic = photonic,
        sealed_bytes = SEALED_EPOCH,
        max_epochs = MAX_PQC_EPOCHS,
        used = PQC_USED_BYTES,
        head = PQC_HEADROOM_BYTES,
        raw = RAW_FRAME_CAPACITY,
        rem = RAW_FRAME_REMAINDER,
        root = hex_encode(&sealed.merkle_root),
        domain = core::str::from_utf8(EPOCH_DOMAIN).unwrap(),
        sig_len = sealed.slh_dsa_signature.len(),
        pk = hex_encode(&sealed.public_key),
        sig = hex_encode(&sealed.slh_dsa_signature),
    );

    if let Some(parent) = std::path::Path::new(&out).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).expect("create output directory");
        }
    }
    fs::write(&out, &body).expect("write witness");
    eprintln!(
        "sealed {} frames, merkle {}, signature {} bytes -> {}",
        sealed.frames.len(),
        hex_encode(&sealed.merkle_root),
        sealed.slh_dsa_signature.len(),
        out
    );
    let _ = key_material;
    ExitCode::SUCCESS
}
