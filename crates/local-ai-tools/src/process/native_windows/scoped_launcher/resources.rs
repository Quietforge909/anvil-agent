//! Resolve concrete admitted helper resources before any operating-system grant.
//! This is not a project-wide process policy; ordinary Full execution bypasses
//! this Limited helper adapter, retaining its original behavior.
use super::NativeScopedWindowsLauncher;
use crate::process::{
    McpStdioProfile, WindowsAccessMode, WindowsMcpProcessProfile, WindowsYoutubeAdapter,
    WindowsYoutubeProfile,
    pdf_windows::{WindowsPdfTextExtractor, WindowsPdfTextExtractorProfile},
    scoped_windows::*,
};
use local_ai_core::{EgressPolicy, Sha256Digest};
use local_ai_host::filesystem::{Root, file_state};
#[cfg(test)]
use local_ai_host::private_fs;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, Read},
    path::Path,
};

fn error(message: impl std::fmt::Display) -> io::Error {
    io::Error::other(message.to_string())
}
fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(error(message))
    }
}
fn read(launcher: &NativeScopedWindowsLauncher, sha: Sha256Digest) -> io::Result<Value> {
    let receipt = launcher.evidence.verify(sha).map_err(error)?;
    let bytes = launcher
        .evidence
        .read_verified(sha, receipt.bytes, 16 * 1024 * 1024)
        .map_err(error)?;
    serde_json::from_slice(&bytes).map_err(error)
}
fn decode<T: DeserializeOwned>(value: &Value) -> io::Result<T> {
    serde_json::from_value(value.clone()).map_err(error)
}
fn bounded(
    request: &ScopedRequest,
    stdout: u64,
    stderr: u64,
    ready: Option<&[u8]>,
    release: Option<&[u8]>,
) -> bool {
    matches!(&request.io, ScopedIo::Bounded { maximum_stdout_bytes, maximum_stderr_bytes, readiness_prefix, release_stdin }
        if *maximum_stdout_bytes == stdout && *maximum_stderr_bytes == stderr
        && readiness_prefix.as_deref() == ready && release_stdin.as_deref() == release)
}
fn temporary(
    launcher: &NativeScopedWindowsLauncher,
    invocation: &ScopedInvocation,
    root: &Path,
    resource: &str,
    binding: Sha256Digest,
) -> io::Result<()> {
    let request = &invocation.request;
    let path = &request.working_directory;
    require(
        root.canonicalize()? == root,
        "Helper private resource root is not canonical",
    )?;
    require(
        path.canonicalize()? == *path,
        "Helper temporary directory is not canonical",
    )?;
    require(
        path.parent() == Some(root),
        "Helper temporary directory is outside its admitted private resource",
    )?;
    require(
        super::super::project_access::verify_scoped_private_custody(launcher, invocation, path)?,
        "Helper temporary directory does not have owner-private custody",
    )?;
    require(
        request.directories
            == vec![ScopedDirectory {
                root: path.clone(),
                access: ScopedDirectoryAccess::ReadWrite,
                binding: ScopedDirectoryBinding::ChatScratch {
                    desktop_binding_evidence_sha256: binding,
                    resource_name: resource.into(),
                },
            }],
        "Helper temporary grant differs from its exact private resource",
    )?;
    let _root = Root::open(path)?;
    Ok(())
}

pub(super) fn verify(
    launcher: &NativeScopedWindowsLauncher,
    invocation: &ScopedInvocation,
) -> io::Result<()> {
    invocation.verify_identity().map_err(error)?;
    require(
        invocation.authority == launcher.authority
            && launcher.profile.mode == WindowsAccessMode::Limited,
        "Helper launch does not match its actual Limited desktop binding",
    )?;
    match &invocation.origin {
        ScopedInvocationOrigin::RuntimeService(service) => require(
            *service == launcher.service,
            "Helper startup differs from its actual retained resource episode",
        )?,
        ScopedInvocationOrigin::ModelAttempt(attempt) => attempt.validate().map_err(error)?,
        ScopedInvocationOrigin::OwnerIngress(_)
            if invocation.request.capability == ScopedCapability::PdfText => {}
        _ => return Err(error("Unrecognized helper execution origin")),
    }
    let request = &invocation.request;
    let _image = super::super::verify_executable(&request.program).map_err(error)?;
    for tree in &request.runtime_read_execute {
        crate::process::verify_runtime_tree(tree).map_err(error)?;
    }
    match request.capability {
        ScopedCapability::PdfText => pdf(launcher, invocation),
        ScopedCapability::YoutubeSearch | ScopedCapability::YoutubeMetadata => {
            youtube(launcher, invocation)
        }
        ScopedCapability::McpStdio => mcp(launcher, invocation),
        ScopedCapability::GitLocal => git(launcher, invocation),
    }
}

fn pdf(launcher: &NativeScopedWindowsLauncher, invocation: &ScopedInvocation) -> io::Result<()> {
    let raw: WindowsPdfTextExtractorProfile = decode(&launcher.runtime.bound_research["pdf"])?;
    let adapter = WindowsPdfTextExtractor::new(raw, &launcher.evidence).map_err(error)?;
    let profile = adapter.profile();
    let request = &invocation.request;
    temporary(
        launcher,
        invocation,
        &profile.scratch_root,
        "pdf-scratch",
        launcher.authority.desktop_binding_evidence_sha256,
    )?;
    require(
        profile.mode == WindowsAccessMode::Limited
            && request.program == profile.parser
            && request.runtime_read_execute == vec![profile.runtime_tree.clone()]
            && request.environment == profile.fixed_environment
            && request.network == ScopedNetwork::Offline
            && request.egress_policy == EgressPolicy::Offline
            && request.timeout_ms == profile.timeout_ms
            && request.terminate_grace_ms == profile.terminate_grace_ms
            && bounded(
                request,
                profile.maximum_text_bytes as u64,
                profile.maximum_diagnostic_bytes as u64,
                None,
                None,
            ),
        "PDF request differs from its admitted native extractor",
    )?;
    let input = request.working_directory.join("input.pdf");
    let expected = vec![
        "-enc".into(),
        "UTF-8".into(),
        "-nopgbrk".into(),
        "-eol".into(),
        "unix".into(),
        local_ai_host::shell_path(&input)?
            .to_string_lossy()
            .into_owned(),
        "-".into(),
    ];
    require(
        request.arguments == expected,
        "PDF arguments differ from the bounded extraction operation",
    )?;
    let command = read(launcher, request.request_evidence_sha256)?;
    require(
        command["schema"] == "local-ai.scoped-pdf-request.v1"
            && command["runtime_sha256"]
                == json!(Sha256Digest::hash(
                    &serde_json::to_vec(adapter.runtime_receipt()).map_err(error)?
                )),
        "PDF request does not retain its actual extractor identity",
    )?;
    let size = command["input_bytes"]
        .as_u64()
        .filter(|s| *s > 0 && *s <= profile.maximum_pdf_bytes)
        .ok_or_else(|| error("PDF input exceeds its admitted payload bound"))?;
    let sha: Sha256Digest = decode(&command["input_sha256"])?;
    let payload = launcher
        .evidence
        .read_verified(sha, size, profile.maximum_pdf_bytes)
        .map_err(error)?;
    let root = Root::open(&request.working_directory)?;
    let (mut file, before) = root.open_read("input.pdf").map_err(error)?;
    require(
        before.links == 1 && u64::try_from(before.size).ok() == Some(size),
        "PDF staged input custody changed",
    )?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(size + 1)
        .read_to_end(&mut bytes)?;
    require(
        file_state(&file)? == before && bytes == payload,
        "PDF staged input differs from the verified owner/tool payload",
    )?;
    if let ScopedInvocationOrigin::OwnerIngress(origin) = &invocation.origin {
        crate::process::pdf_windows::verify_owner_upload(&launcher.evidence, origin, &payload)
            .map_err(error)?;
    }
    Ok(())
}

fn youtube(
    launcher: &NativeScopedWindowsLauncher,
    invocation: &ScopedInvocation,
) -> io::Result<()> {
    let raw: WindowsYoutubeProfile = decode(&launcher.runtime.bound_research["youtube"])?;
    let adapter = WindowsYoutubeAdapter::new(raw, &launcher.evidence)
        .map_err(|failure| error(format!("{}: {}", failure.code, failure.message)))?;
    let profile = adapter.profile();
    let request = &invocation.request;
    temporary(
        launcher,
        invocation,
        &profile.scratch_root,
        "youtube-scratch",
        launcher.authority.desktop_binding_evidence_sha256,
    )?;
    let command = read(launcher, request.request_evidence_sha256)?;
    let subject = command["subject"]
        .as_str()
        .ok_or_else(|| error("Missing bounded YouTube subject"))?;
    let limit = command["limit"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| error("Invalid YouTube result bound"))?;
    let operation = match request.capability {
        ScopedCapability::YoutubeSearch
            if local_ai_research::validate_youtube_query(subject, limit) =>
        {
            "search"
        }
        ScopedCapability::YoutubeMetadata
            if local_ai_research::valid_youtube_video_id(subject) && limit == 1 =>
        {
            "metadata"
        }
        _ => {
            return Err(error(
                "YouTube operation does not match its existing bounded adapter",
            ));
        }
    };
    let expected = vec![
        "-I".into(),
        "-B".into(),
        "-u".into(),
        "-X".into(),
        "utf8".into(),
        local_ai_host::shell_path(&profile.adapter.path)?
            .to_string_lossy()
            .into_owned(),
        operation.into(),
        subject.into(),
        limit.to_string(),
    ];
    let mut environment = profile.fixed_environment.clone();
    for key in ["HOME", "TEMP", "TMP"] {
        environment.insert(
            key.into(),
            request.working_directory.to_string_lossy().into_owned(),
        );
    }
    require(
        command["schema"] == "local-ai.scoped-youtube-request.v1"
            && command["operation"] == operation
            && command["runtime_sha256"]
                == json!(Sha256Digest::hash(
                    &serde_json::to_vec(adapter.runtime_receipt()).map_err(error)?
                ))
            && profile.mode == WindowsAccessMode::Limited
            && request.program == profile.python
            && request.runtime_read_execute == vec![profile.runtime_tree.clone()]
            && request.arguments == expected
            && request.environment == environment
            && request.network == ScopedNetwork::InternetClient
            && request.egress_policy == EgressPolicy::OwnerAuthorizedSession
            && request.timeout_ms == profile.timeout_ms
            && request.terminate_grace_ms == 1000
            && bounded(
                request,
                profile.maximum_metadata_bytes as u64,
                8192,
                Some(b"LOCAL_AI_YOUTUBE_READY\r\n"),
                Some(b"GO\n"),
            ),
        "YouTube request differs from its actual admitted adapter",
    )?;
    Ok(())
}

fn mcp(launcher: &NativeScopedWindowsLauncher, invocation: &ScopedInvocation) -> io::Result<()> {
    let process: WindowsMcpProcessProfile = decode(&launcher.runtime.bound_tools["mcp_process"])?;
    let profile: McpStdioProfile = decode(&launcher.runtime.bound_tools["mcp_documents"])?;
    let request = &invocation.request;
    let program = process
        .programs
        .get(&profile.process.program)
        .ok_or_else(|| error("MCP program was not admitted"))?;
    let scratch = request
        .directories
        .iter()
        .find_map(|d| match &d.binding {
            ScopedDirectoryBinding::ChatScratch { resource_name, .. }
                if resource_name == "mcp-scratch" =>
            {
                Some(d.root.clone())
            }
            _ => None,
        })
        .ok_or_else(|| error("MCP service has no private scratch resource"))?;
    let root = launcher
        .runtime
        .process_immediate
        .state_root
        .parent()
        .ok_or_else(|| error("Missing admitted chat runtime root"))?
        .join("mcp-scratch");
    require(
        root.canonicalize()? == root
            && scratch.parent() == Some(root.as_path())
            && scratch.canonicalize()? == scratch
            && super::super::project_access::verify_scoped_private_custody(
                launcher, invocation, &scratch,
            )?,
        "MCP scratch escaped its admitted chat resource",
    )?;
    let writes = profile
        .effects
        .iter()
        .any(|e| matches!(e, crate::catalog::EffectClass::WorkspaceMutation));
    let dirs = vec![
        ScopedDirectory {
            root: launcher.authority.project_root.clone(),
            access: if writes {
                ScopedDirectoryAccess::ReadWrite
            } else {
                ScopedDirectoryAccess::ReadOnly
            },
            binding: ScopedDirectoryBinding::SelectedProject {
                desktop_binding_evidence_sha256: launcher.authority.desktop_binding_evidence_sha256,
            },
        },
        ScopedDirectory {
            root: scratch.clone(),
            access: ScopedDirectoryAccess::ReadWrite,
            binding: ScopedDirectoryBinding::ChatScratch {
                desktop_binding_evidence_sha256: launcher.authority.desktop_binding_evidence_sha256,
                resource_name: "mcp-scratch".into(),
            },
        },
    ];
    let mut environment = process.fixed_environment.clone();
    environment.extend(profile.process.environment.clone());
    let names = ["TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"];
    environment.retain(|key, _| !names.iter().any(|n| key.eq_ignore_ascii_case(n)));
    let spelling = local_ai_host::shell_path(&scratch)?
        .to_string_lossy()
        .into_owned();
    for key in names {
        environment.insert(key.into(), spelling.clone());
    }
    let cwd = process
        .workspace_root
        .join(profile.process.working_directory.as_deref().unwrap_or("."))
        .canonicalize()?;
    require(
        cwd.starts_with(&process.workspace_root)
            && request.working_directory == cwd
            && process.mode == WindowsAccessMode::Limited
            && request.program == *program
            && request.runtime_read_execute == process.runtime_trees
            && !process.runtime_trees.is_empty()
            && request.arguments == profile.process.arguments
            && request.environment == environment
            && request.directories == dirs
            && request.egress_policy == profile.egress_policy
            && request.network
                == (if profile.egress_policy == EgressPolicy::Offline {
                    ScopedNetwork::Offline
                } else {
                    ScopedNetwork::InternetClient
                })
            && request.timeout_ms == 0
            && request.terminate_grace_ms == profile.shutdown_timeout_ms.clamp(1, 60000)
            && matches!(&request.io, ScopedIo::Stdio { maximum_frame_bytes, maximum_session_bytes: 0, maximum_stderr_bytes: 1048576 } if *maximum_frame_bytes == profile.maximum_result_bytes),
        "MCP launch differs from its admitted server, effects or service lifetime",
    )?;
    let command = read(launcher, request.request_evidence_sha256)?;
    require(
        command == json!([process, profile, environment, scratch]),
        "MCP captured launch receipt differs from its exact native request",
    )?;
    Ok(())
}

fn git(launcher: &NativeScopedWindowsLauncher, invocation: &ScopedInvocation) -> io::Result<()> {
    let profile: crate::workspace::GitWorkspaceProfile =
        decode(&launcher.runtime.bound_tools["workspace_git"])?;
    let request = &invocation.request;
    require(
        profile.mode == WindowsAccessMode::Limited
            && request.program == profile.git
            && request.runtime_read_execute
                == profile.runtime_tree.clone().into_iter().collect::<Vec<_>>()
            && profile.runtime_tree.is_some()
            && request.network == ScopedNetwork::Offline
            && request.egress_policy == EgressPolicy::Offline
            && request.timeout_ms > 0
            && request.timeout_ms
                <= profile
                    .setup_timeout_ms
                    .max(profile.materialization_timeout_ms)
            && request.terminate_grace_ms == profile.terminate_grace_ms,
        "Git launch differs from its admitted offline runtime",
    )?;
    let (stdout, stderr) = match &request.io {
        ScopedIo::Bounded {
            maximum_stdout_bytes,
            maximum_stderr_bytes,
            readiness_prefix: None,
            release_stdin: None,
        } if *maximum_stdout_bytes > 0
            && *maximum_stdout_bytes <= profile.maximum_output_bytes as u64
            && *maximum_stderr_bytes > 0
            && *maximum_stderr_bytes <= profile.maximum_output_bytes as u64 =>
        {
            (*maximum_stdout_bytes, *maximum_stderr_bytes)
        }
        _ => {
            return Err(error(
                "Git capture exceeds its admitted bounded command contract",
            ));
        }
    };
    let preparations = request
        .directories
        .iter()
        .filter_map(|d| match d.binding {
            ScopedDirectoryBinding::GitPreparation {
                preparation_evidence_sha256,
            } => Some(preparation_evidence_sha256),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if preparations.len() == 1 {
        let sha = *preparations
            .first()
            .ok_or_else(|| error("Missing Git preparation"))?;
        let preparation: crate::workspace::NativeGitPreparation = decode(&read(launcher, sha)?)?;
        preparation
            .verify_invocation(&profile, &launcher.evidence, invocation, sha)
            .map_err(error)?;
    } else if preparations.is_empty() {
        require(
            request.directories
                == vec![ScopedDirectory {
                    root: launcher.authority.project_root.clone(),
                    access: ScopedDirectoryAccess::ReadOnly,
                    binding: ScopedDirectoryBinding::SelectedProject {
                        desktop_binding_evidence_sha256: launcher
                            .authority
                            .desktop_binding_evidence_sha256,
                    },
                }],
            "Git discovery requested an unrecognized writable resource",
        )?;
        let command = read(launcher, request.request_evidence_sha256)?;
        let attempt = match &invocation.origin {
            ScopedInvocationOrigin::ModelAttempt(attempt) => Some(attempt),
            _ => None,
        };
        require(
            command["schema"] == "local-ai.native-scoped-git-command.v1"
                && command["workspace_profile_sha256"]
                    == json!(Sha256Digest::hash(
                        &serde_json::to_vec(&profile).map_err(error)?
                    ))
                && command["arguments"] == json!(request.arguments)
                && command["environment"] == json!(request.environment)
                && request.working_directory == profile.repository_root
                && command["working_directory"] == json!(request.working_directory)
                && command["directories"] == json!(request.directories)
                && command["timeout_ms"] == request.timeout_ms
                && command["terminate_grace_ms"] == request.terminate_grace_ms
                && command["maximum_stdout_bytes"] == stdout
                && command["maximum_stderr_bytes"] == stderr
                && command["source_attempt"] == json!(attempt),
            "Git discovery does not match its retained actual command",
        )?;
        if let ScopedInvocationOrigin::RuntimeService(service) = &invocation.origin {
            require(
                command["runtime_service"] == json!(service),
                "Git startup command belongs to a different resource episode",
            )?;
        }
    } else {
        return Err(error("Git launch mixes unrelated preparation records"));
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    //! Resource-verifier component fixtures only. No program, model or GUI is
    //! launched; actual launch/custody is qualified separately.
    use super::super::NativeScopedRuntimeEvidence;
    use super::*;
    use crate::{
        process::{PinnedExecutable, RuntimeTreeLimits, measure_runtime_tree},
        scoped_attempt::{self, ScopedAttemptIdentity},
    };
    use local_ai_core::*;
    use local_ai_store::EvidenceStore;

    pub(in crate::process::native_windows::scoped_launcher) fn harness(
        temp: &Path,
    ) -> (
        NativeScopedWindowsLauncher,
        WindowsPdfTextExtractorProfile,
        scoped_attempt::ScopedAttemptGuard,
    ) {
        for name in ["project", "runtime", "chat", "chat/pdf-scratch"] {
            private_fs::create_directory(&temp.join(name)).unwrap();
        }
        let project = temp.join("project").canonicalize().unwrap();
        let runtime = temp.join("runtime").canonicalize().unwrap();
        let image = runtime.join("parser.exe");
        std::fs::copy(
            local_ai_host::windows_text::system_directory()
                .unwrap()
                .join("cmd.exe"),
            &image,
        )
        .unwrap();
        let pin = PinnedExecutable {
            name: "pdftotext".into(),
            path: image.canonicalize().unwrap(),
            sha256: Sha256Digest::hash(&std::fs::read(&image).unwrap()),
        };
        let tree = measure_runtime_tree(&runtime, RuntimeTreeLimits::default()).unwrap();
        let evidence = EvidenceStore::open(temp.join("evidence")).unwrap();
        let attempt = ScopedAttemptIdentity {
            version: 1,
            action_attempt_id: ActionAttemptId::new(),
            action_id: ActionId::new(),
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
            tool: "research.select".into(),
            arguments_sha256: Sha256Digest::hash(b"component request"),
        };
        let authority = ScopedAuthority {
            version: 1,
            execution_host_id: "component-host".into(),
            chat_id: None,
            conversation_id: ConversationId::new(),
            owner_id: Some(OwnerId::new()),
            task_id: Some(attempt.task_id),
            workbench_id: Some(attempt.workbench_id),
            project_root: project.clone(),
            desktop_binding_evidence_sha256: Sha256Digest::hash(b"component desktop"),
            runtime_profile_evidence_sha256: Sha256Digest::hash(b"component runtime"),
        };
        let service = ScopedRuntimeService {
            version: 1,
            execution_host_id: authority.execution_host_id.clone(),
            conversation_id: authority.conversation_id,
            task_id: attempt.task_id,
            workbench_id: attempt.workbench_id,
            worker_lease_id: WorkerLeaseId::new(),
            worker_id: WorkerId::new(),
            lease_generation: 1,
            worker_lease_integrity_sha256: Sha256Digest::hash(b"component worker"),
            runtime_profile_evidence_sha256: authority.runtime_profile_evidence_sha256,
            service_name: "native.directory.runtime".into(),
            service_profile_sha256: authority.runtime_profile_evidence_sha256,
            startup_intent_evidence_sha256: Sha256Digest::hash(b"component startup"),
        };
        let profile = super::super::super::WindowsProcessProfile {
            version: 1,
            chat_id: authority.conversation_id,
            mode: WindowsAccessMode::Limited,
            workspace_root: Some(project),
            state_root: temp.join("chat/durable-immediate-processes"),
            evidence_root: evidence.root().into(),
            worker: pin.clone(),
            supervisor: pin.clone(),
            shells: vec![],
            project_access: None,
            maximum_timeout_ms: 1000,
        };
        let pdf = WindowsPdfTextExtractorProfile {
            version: 1,
            mode: WindowsAccessMode::Limited,
            extractor_revision: "component-only".into(),
            poppler_version: "component-only; parser not executed".into(),
            artifact_url: "fixture://resource-contract".into(),
            artifact_sha256: pin.sha256,
            build_commit: "a".repeat(40),
            parser: pin,
            runtime_tree: tree,
            scratch_root: temp.join("chat/pdf-scratch").canonicalize().unwrap(),
            fixed_environment: Default::default(),
            timeout_ms: 1000,
            terminate_grace_ms: 100,
            maximum_pdf_bytes: 4096,
            maximum_text_bytes: 4096,
            maximum_diagnostic_bytes: 1024,
        };
        let runtime = NativeScopedRuntimeEvidence {
            version: 1,
            execution_host_id: authority.execution_host_id.clone(),
            conversation_id: authority.conversation_id,
            runtime_manifest_evidence_sha256: Sha256Digest::hash(b"component manifest"),
            process_immediate: profile.clone(),
            process_durable: profile.clone(),
            bound_tools: json!({}),
            bound_research: json!({"pdf": pdf}),
            evidence_store: evidence.runtime_receipt().unwrap(),
        };
        (
            NativeScopedWindowsLauncher {
                profile,
                authority,
                service,
                evidence,
                runtime,
            },
            pdf,
            scoped_attempt::enter(attempt).unwrap(),
        )
    }

    pub(in crate::process::native_windows::scoped_launcher) fn pdf_request(
        launcher: &NativeScopedWindowsLauncher,
        profile: &WindowsPdfTextExtractorProfile,
    ) -> ScopedRequest {
        let dir = profile.scratch_root.join("exact-child");
        private_fs::create_directory(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let payload = b"%PDF-component payload only";
        std::fs::write(dir.join("input.pdf"), payload).unwrap();
        let input = launcher.evidence.put_bytes(payload).unwrap();
        let adapter = WindowsPdfTextExtractor::new(profile.clone(), &launcher.evidence).unwrap();
        let command = launcher.evidence.put_bytes(&serde_json::to_vec(&json!({"schema":"local-ai.scoped-pdf-request.v1",
            "input_sha256":input.sha256,"input_bytes":input.bytes,"runtime_sha256":Sha256Digest::hash(&serde_json::to_vec(adapter.runtime_receipt()).unwrap())})).unwrap()).unwrap();
        ScopedRequest {
            capability: ScopedCapability::PdfText,
            request_evidence_sha256: command.sha256,
            program: profile.parser.clone(),
            runtime_read_execute: vec![profile.runtime_tree.clone()],
            arguments: vec![
                "-enc".into(),
                "UTF-8".into(),
                "-nopgbrk".into(),
                "-eol".into(),
                "unix".into(),
                local_ai_host::shell_path(&dir.join("input.pdf"))
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                "-".into(),
            ],
            environment: profile.fixed_environment.clone(),
            working_directory: dir.clone(),
            directories: vec![ScopedDirectory {
                root: dir,
                access: ScopedDirectoryAccess::ReadWrite,
                binding: ScopedDirectoryBinding::ChatScratch {
                    desktop_binding_evidence_sha256: launcher
                        .authority
                        .desktop_binding_evidence_sha256,
                    resource_name: "pdf-scratch".into(),
                },
            }],
            network: ScopedNetwork::Offline,
            egress_policy: EgressPolicy::Offline,
            timeout_ms: profile.timeout_ms,
            terminate_grace_ms: profile.terminate_grace_ms,
            io: ScopedIo::Bounded {
                maximum_stdout_bytes: profile.maximum_text_bytes as u64,
                maximum_stderr_bytes: profile.maximum_diagnostic_bytes as u64,
                readiness_prefix: None,
                release_stdin: None,
            },
        }
    }

    #[test]
    fn pdf_resource_contract_matches_payload_and_rejects_rebound_arguments_limits_or_scope() {
        let temp = tempfile::tempdir().unwrap();
        let (launcher, profile, _guard) = harness(temp.path());
        let request = pdf_request(&launcher, &profile);
        let invocation =
            ScopedInvocation::for_current_attempt(launcher.authority.clone(), request.clone())
                .unwrap();
        verify(&launcher, &invocation).unwrap();
        let mut wrong = request.clone();
        wrong.arguments[1] = "other-encoding".into();
        assert!(
            verify(
                &launcher,
                &ScopedInvocation::for_current_attempt(launcher.authority.clone(), wrong).unwrap()
            )
            .is_err()
        );
        let mut wrong = request.clone();
        wrong.timeout_ms += 1;
        assert!(
            verify(
                &launcher,
                &ScopedInvocation::for_current_attempt(launcher.authority.clone(), wrong).unwrap()
            )
            .is_err()
        );
        let mut wrong = request.clone();
        wrong.directories[0].binding = ScopedDirectoryBinding::ChatScratch {
            desktop_binding_evidence_sha256: launcher.authority.desktop_binding_evidence_sha256,
            resource_name: "mcp-scratch".into(),
        };
        assert!(
            verify(
                &launcher,
                &ScopedInvocation::for_current_attempt(launcher.authority.clone(), wrong).unwrap()
            )
            .is_err()
        );
        let mut wrong = request;
        wrong.program.name = "different-program".into();
        assert!(
            verify(
                &launcher,
                &ScopedInvocation::for_current_attempt(launcher.authority.clone(), wrong).unwrap()
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read_dir(&launcher.authority.project_root)
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn pdf_resource_contract_rejects_staged_input_changed_after_request_retention() {
        let temp = tempfile::tempdir().unwrap();
        let (launcher, profile, _guard) = harness(temp.path());
        let request = pdf_request(&launcher, &profile);
        let invocation =
            ScopedInvocation::for_current_attempt(launcher.authority.clone(), request.clone())
                .unwrap();
        std::fs::write(
            request.working_directory.join("input.pdf"),
            b"different bytes",
        )
        .unwrap();
        assert!(verify(&launcher, &invocation).is_err());
    }
}
