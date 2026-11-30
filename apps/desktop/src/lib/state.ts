import type {
  ArchiveSummary,
  ErrorKind,
  ExtractMode,
  PackFormat,
  ProgressPayload,
  UnpackWarning,
} from "../types";
import type { SplitPreset } from "./pack";

export type ActiveOperationKind = "pack" | "unpack" | "fix";

export interface ActiveOperation {
  opId: string;
  kind: ActiveOperationKind;
  startedAtMs: number;
  cancelling: boolean;
  progress: ProgressPayload | null;
}

export interface PasswordPromptState {
  purpose: "inspect" | "unpack" | "fix";
  archivePath: string;
  invalidAttempt: boolean;
  destPath?: string;
  selectedOnly?: boolean;
  encodingOverride?: string | null;
}

export type BannerTone = "success" | "warning" | "error" | "info";

export interface FormattedWarningItem {
  kind: UnpackWarning["kind"];
  label: string;
  path: string;
  target?: string;
  reason: string;
}

export interface BannerNotice {
  tone: BannerTone;
  title: string;
  detail?: string;
  guidance?: string;
  revealPath?: string;
  warnings?: FormattedWarningItem[];
}

export interface PackDraftState {
  inputs: string[];
  outputZip: string;
  format: PackFormat;
  compressionLevel: number;
  excludeOsJunk: boolean;
  overwrite: boolean;
  password: string;
  splitPreset: SplitPreset;
  splitCustomMb: string;
}

export interface DesktopState {
  archivePath: string | null;
  pendingArchivePath: string | null;
  pendingEncodingOverride: string | null;
  summary: ArchiveSummary | null;
  loadingArchive: boolean;
  encodingOverride: string | null;
  archivePassword: string | null;
  showOsJunk: boolean;
  extractMode: ExtractMode;
  revealAfterExtract: boolean;
  overwriteExisting: boolean;
  activeFolder: string;
  searchQuery: string;
  selectedIndices: number[];
  packDraft: PackDraftState | null;
  passwordPrompt: PasswordPromptState | null;
  activeOp: ActiveOperation | null;
  notice: BannerNotice | null;
}

export const INITIAL_DESKTOP_STATE: DesktopState = {
  archivePath: null,
  pendingArchivePath: null,
  pendingEncodingOverride: null,
  summary: null,
  loadingArchive: false,
  encodingOverride: null,
  archivePassword: null,
  showOsJunk: false,
  extractMode: "smart",
  revealAfterExtract: true,
  overwriteExisting: false,
  activeFolder: "",
  searchQuery: "",
  selectedIndices: [],
  packDraft: null,
  passwordPrompt: null,
  activeOp: null,
  notice: null,
};

export type DesktopAction =
  | { type: "inspect_start"; archivePath: string; encodingOverride: string | null }
  | {
      type: "inspect_success";
      archivePath: string;
      summary: ArchiveSummary;
      encodingOverride: string | null;
      password: string | null;
    }
  | {
      type: "inspect_error";
      archivePath: string;
      errorKind: ErrorKind;
      notice: BannerNotice;
    }
  | { type: "close_archive" }
  | { type: "set_archive_password"; password: string | null }
  | { type: "set_show_os_junk"; value: boolean }
  | { type: "set_extract_mode"; mode: ExtractMode }
  | { type: "set_reveal_after"; value: boolean }
  | { type: "set_overwrite_existing"; value: boolean }
  | { type: "set_active_folder"; folder: string }
  | { type: "set_search_query"; query: string }
  | { type: "set_selected_indices"; indices: number[] }
  | { type: "open_pack_modal"; draft: PackDraftState }
  | { type: "update_pack_draft"; patch: Partial<PackDraftState> }
  | { type: "close_pack_modal" }
  | { type: "open_password_prompt"; prompt: PasswordPromptState }
  | { type: "close_password_prompt" }
  | { type: "operation_start"; opId: string; kind: ActiveOperationKind; startedAtMs: number }
  | { type: "operation_progress"; payload: ProgressPayload }
  | { type: "operation_cancelling" }
  | { type: "operation_finish"; notice: BannerNotice | null }
  | { type: "set_notice"; notice: BannerNotice | null };

export function desktopReducer(state: DesktopState, action: DesktopAction): DesktopState {
  switch (action.type) {
    case "inspect_start":
      return {
        ...state,
        pendingArchivePath: action.archivePath,
        pendingEncodingOverride: action.encodingOverride,
        loadingArchive: true,
        notice: null,
      };
    case "inspect_success": {
      const sameArchive = state.archivePath === action.archivePath;
      return {
        ...state,
        archivePath: action.archivePath,
        pendingArchivePath: null,
        pendingEncodingOverride: null,
        summary: action.summary,
        loadingArchive: false,
        encodingOverride: action.encodingOverride,
        archivePassword: action.password,
        activeFolder: sameArchive ? state.activeFolder : "",
        searchQuery: sameArchive ? state.searchQuery : "",
        selectedIndices: sameArchive ? state.selectedIndices : [],
        passwordPrompt: null,
      };
    }
    case "inspect_error": {
      const needsPassword =
        action.errorKind === "password_required" || action.errorKind === "invalid_password";
      if (needsPassword) {
        return {
          ...state,
          loadingArchive: false,
          passwordPrompt: {
            purpose: "inspect",
            archivePath: action.archivePath,
            invalidAttempt: action.errorKind === "invalid_password",
            encodingOverride: state.pendingEncodingOverride,
          },
          pendingArchivePath: null,
          pendingEncodingOverride: null,
        };
      }
      return {
        ...state,
        loadingArchive: false,
        pendingArchivePath: null,
        pendingEncodingOverride: null,
        notice: action.notice,
      };
    }
    case "close_archive":
      return {
        ...state,
        archivePath: null,
        pendingArchivePath: null,
        pendingEncodingOverride: null,
        summary: null,
        loadingArchive: false,
        encodingOverride: null,
        archivePassword: null,
        activeFolder: "",
        searchQuery: "",
        selectedIndices: [],
      };
    case "set_archive_password":
      return { ...state, archivePassword: action.password };
    case "set_show_os_junk":
      return { ...state, showOsJunk: action.value };
    case "set_extract_mode":
      return { ...state, extractMode: action.mode };
    case "set_reveal_after":
      return { ...state, revealAfterExtract: action.value };
    case "set_overwrite_existing":
      return { ...state, overwriteExisting: action.value };
    case "set_active_folder":
      return { ...state, activeFolder: action.folder };
    case "set_search_query":
      return { ...state, searchQuery: action.query };
    case "set_selected_indices":
      return { ...state, selectedIndices: action.indices };
    case "open_pack_modal":
      return { ...state, packDraft: action.draft, notice: null };
    case "update_pack_draft":
      if (!state.packDraft) return state;
      return { ...state, packDraft: { ...state.packDraft, ...action.patch } };
    case "close_pack_modal":
      return { ...state, packDraft: null };
    case "open_password_prompt":
      return { ...state, passwordPrompt: action.prompt };
    case "close_password_prompt":
      return {
        ...state,
        passwordPrompt: null,
        pendingArchivePath: null,
        pendingEncodingOverride: null,
      };
    case "operation_start":
      return {
        ...state,
        packDraft: action.kind === "pack" ? null : state.packDraft,
        passwordPrompt: null,
        notice: null,
        activeOp: {
          opId: action.opId,
          kind: action.kind,
          startedAtMs: action.startedAtMs,
          cancelling: false,
          progress: null,
        },
      };
    case "operation_progress":
      if (!state.activeOp || state.activeOp.opId !== action.payload.op_id) {
        return state;
      }
      return {
        ...state,
        activeOp: {
          ...state.activeOp,
          progress: action.payload,
        },
      };
    case "operation_cancelling":
      if (!state.activeOp) return state;
      return {
        ...state,
        activeOp: {
          ...state.activeOp,
          cancelling: true,
        },
      };
    case "operation_finish":
      return {
        ...state,
        activeOp: null,
        notice: action.notice,
      };
    case "set_notice":
      return { ...state, notice: action.notice };
  }
}
