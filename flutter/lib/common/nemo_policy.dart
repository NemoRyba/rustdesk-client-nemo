// TBFDesk: connect-time policy checks (FLUTTER-PORT A13). Port of createNewConnect and
// its helpers in src/ui/index.tis. client.rs enforces the same rules again in Rust; these
// checks give the user the reason before a session window opens.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' show isDesktop, translate;
import 'package:flutter_hbb/consts.dart' show kColorWarn;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

/// Why the server's policy is not applied on this computer ("" = it is), from the
/// poller's "nemo-policy-problem" ("code|detail"). Same wording as Sciter's
/// nemoPolicyProblemText (src/ui/index.tis).
String nemoPolicyProblemText(String raw) {
  if (raw.isEmpty) return '';
  final i = raw.indexOf('|');
  final code = i < 0 ? raw : raw.substring(0, i);
  final detail = i < 0 ? '' : raw.substring(i + 1);
  final String why;
  switch (code) {
    case 'stale':
      why = translate('nemo_policy_clock_ahead').replaceAll('{min}', detail);
      break;
    case 'future':
      why = translate('nemo_policy_clock_behind').replaceAll('{min}', detail);
      break;
    case 'rollback':
      why = translate('nemo_policy_rollback');
      break;
    case 'signature':
      why = translate('nemo_policy_signature');
      break;
    // 1.4.28: why the server refused the poll, named before the clock
    // (nemo_management_client::refused_poll_problem).
    case 'nokey':
      why = translate('nemo_policy_nokey');
      break;
    case 'claim-pending':
      why = translate('nemo_policy_claim_pending');
      break;
    case 'claim-denied':
      why = translate('nemo_policy_claim_denied');
      break;
    case 'key-refused':
      why = translate('nemo_policy_key_refused');
      break;
    // 1.4.28: a signed "removed" notice -- not a policy that failed to apply, the end of
    // this machine's membership; said on its own, without the "not applied" lead-in.
    case 'removed':
      return translate('nemo_policy_removed');
    case 'failed':
      why = '${translate('nemo_policy_failed')} $detail';
      break;
    default:
      why = '($code)';
  }
  return '${translate('nemo_policy_not_applied')} $why';
}

const String kNemoPolicySource = 'nemo-policy-source';
const String kNemoPolicyName = 'nemo-policy-name';
const String kNemoLoggedInUser = 'nemo-logged-in-user';
const String kNemoPolicyProblem = 'nemo-policy-problem';

/// TBFDesk 1.4.28: which policy this computer runs, e.g. "Policy: Office (user bob)",
/// from the applied policy's "nemo-policy-source" / "nemo-policy-name" (server 1.1.21+)
/// and "nemo-logged-in-user". "" when no policy names its source: not managed, no policy
/// accepted yet, or an older server.
String nemoAppliedPolicyText(
    {required String source, required String name, required String user}) {
  // A named policy, optionally qualified; nothing when the server sent no name.
  String named([String qualifier = '']) =>
      name.isEmpty ? '' : (qualifier.isEmpty ? name : '$name ($qualifier)');
  // The user's own settings / admin, with the signed-in user when known.
  String withUser(String what) => user.isEmpty ? what : '$what ($user)';
  final String what;
  switch (source) {
    case '':
      what = '';
      break;
    case 'device':
      what = named();
      break;
    case 'device-inline':
      what = translate('own device settings');
      break;
    case 'global':
      what = translate('global default settings');
      break;
    case 'user':
      what = named(user.isEmpty ? '' : '${translate('user')} $user');
      break;
    case 'default':
      what = named(translate('default for users'));
      break;
    case 'user-inline':
      what = withUser(translate('own user settings'));
      break;
    case 'admin':
      what = withUser(translate('administrator'));
      break;
    default:
      // A source this build does not know (a newer server): its name, if any.
      what = named();
  }
  return what.isEmpty ? '' : '${translate('Policy')}: $what';
}

/// [nemoAppliedPolicyText] for this computer's options now.
/// TBFDesk 1.4.28: desktop, signed in: what THIS user's poll applied, from the per-OS-user
/// "nemo-user-policy-*" LocalConfig keys (nemo_management_client::remember_user_policy).
/// The option map mirrors the service, which polls without the user's token (Windows
/// SYSTEM --server; Linux --server with the token of its own start). Otherwise
/// (signed out, no user resolved yet, Android = one process) the option map.
String nemoAppliedPolicy() {
  if (isDesktop && bind.mainGetLocalOption(key: 'access_token').isNotEmpty) {
    final user = _localOpt(kNemoUserPolicyUser);
    if (user.isNotEmpty) {
      return nemoAppliedPolicyText(
          source: _localOpt(kNemoUserPolicySource),
          name: _localOpt(kNemoUserPolicyName),
          user: user);
    }
  }
  return nemoAppliedPolicyText(
      source: _opt(kNemoPolicySource),
      name: _opt(kNemoPolicyName),
      user: _opt(kNemoLoggedInUser));
}

const String kNemoUserPolicySource = 'nemo-user-policy-source';
const String kNemoUserPolicyName = 'nemo-user-policy-name';
const String kNemoUserPolicyUser = 'nemo-user-policy-user';

String _localOpt(String key) => bind.mainGetLocalOption(key: key).trim();

/// The raw "nemo-policy-problem" ("" = the server's current policy is applied).
String nemoPolicyProblemRaw() => _opt(kNemoPolicyProblem);

/// TBFDesk 1.4.28: the applied-policy line next to the registration status. [text] is
/// [nemoAppliedPolicy]; while [problem] (raw "nemo-policy-problem") is set, a short
/// warn-coloured "server policy not applied" follows it, and the tooltip adds the reason
/// (the warning box on the connection page stays). Nothing when [text] is "".
/// [mobile]: wraps instead of eliding, and the tooltip opens on tap.
Widget nemoAppliedPolicyLabel(String text, String problem,
    {double? fontSize, bool mobile = false}) {
  // TBFDesk 1.4.28: a removed machine says so instead of naming a policy it no longer has.
  if (problem == 'removed' || problem.startsWith('removed|')) {
    return Text(nemoPolicyProblemText(problem),
        maxLines: mobile ? null : 1,
        softWrap: mobile,
        overflow: mobile ? null : TextOverflow.ellipsis,
        style: TextStyle(fontSize: fontSize, color: kColorWarn));
  }
  if (text.isEmpty) return const SizedBox.shrink();
  final why = nemoPolicyProblemText(problem);
  return Tooltip(
    message: why.isEmpty ? text : '$text\n$why',
    triggerMode: mobile ? TooltipTriggerMode.tap : null,
    child: Text.rich(
      TextSpan(children: [
        TextSpan(text: text),
        if (why.isNotEmpty)
          TextSpan(
              text: ' – ${translate('server policy not applied')}',
              style: const TextStyle(color: kColorWarn)),
      ]),
      maxLines: mobile ? null : 1,
      softWrap: mobile,
      overflow: mobile ? null : TextOverflow.ellipsis,
      style: TextStyle(fontSize: fontSize),
    ),
  );
}

/// [nemoAppliedPolicyLabel] that re-reads the options once a second, for a page without
/// a status timer of its own (Android: after NemoRegistrationBadge on the share-screen
/// page). Updates live when a poll applies a new policy or refuses one.
class NemoAppliedPolicy extends StatefulWidget {
  final bool mobile;
  final double? fontSize;

  const NemoAppliedPolicy({Key? key, this.mobile = false, this.fontSize})
      : super(key: key);

  @override
  State<NemoAppliedPolicy> createState() => _NemoAppliedPolicyState();
}

class _NemoAppliedPolicyState extends State<NemoAppliedPolicy> {
  Timer? _timer;
  String _text = '';
  String _problem = '';

  @override
  void initState() {
    super.initState();
    _refresh();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _refresh());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  void _refresh() {
    if (!mounted) return;
    final text = nemoAppliedPolicy();
    final problem = nemoPolicyProblemRaw();
    if (text != _text || problem != _problem) {
      setState(() {
        _text = text;
        _problem = problem;
      });
    }
  }

  @override
  Widget build(BuildContext context) => nemoAppliedPolicyLabel(_text, _problem,
      fontSize: widget.fontSize, mobile: widget.mobile);
}

const String kNemoCompanyNetworkOnly = 'nemo-company-network-only';
const String kNemoOutboundEnabled = 'nemo-outbound-enabled';
const String kNemoOutboundTargets = 'nemo-outbound-targets';

String _opt(String key) => bind.mainGetOptionSync(key: key).trim();

/// The server is locked by a `host=…,key=…` executable name AND no imported setup string
/// has overridden it (common::nemo_exe_custom_server_configured — the rule the Rust side
/// enforces when it drops / re-writes the server options).
Future<bool> nemoExeServerSettingsLocked() async => bind.mainNemoExeServerLocked();

bool nemoCompanyNetworkOnly() => _opt(kNemoCompanyNetworkOnly) == 'Y';

bool nemoOutboundEnabled() => _opt(kNemoOutboundEnabled) != 'N';

/// [nemoOutboundEnabled] for a connection page, re-read once a second: the policy flips
/// under a running window (a new device is pushed "outbound off" until the admin allows
/// it). Connect / Transfer file and the reason line all follow [enabled], so they grey and
/// un-grey live -- Sciter does the same in checkConnectStatus (nemo_outbound_seen,
/// src/ui/index.tis). Owned by the page's State; call [dispose] from its dispose().
class NemoOutboundWatch {
  final RxBool enabled = nemoOutboundEnabled().obs;
  Timer? _timer;

  NemoOutboundWatch() {
    // Assign only on a change: nothing is redrawn while the value holds.
    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      final now = nemoOutboundEnabled();
      if (now != enabled.value) enabled.value = now;
    });
  }

  void dispose() {
    _timer?.cancel();
    _timer = null;
  }
}

bool nemoOutboundTargetAllowed(String id) {
  final targets = _opt(kNemoOutboundTargets);
  if (targets.isEmpty) return true;
  for (final t in targets.split(RegExp(r'[,\s;]+'))) {
    final target = t.trim();
    if (target == '*' || target == id) return true;
  }
  return false;
}

bool _idUsesPublicServer(String id) {
  final at = id.indexOf('@');
  if (at < 0) return false;
  return id.substring(at + 1).split('?')[0].trim().toLowerCase() == 'public';
}

/// Untranslated error text when policy forbids connecting to [rawId], else null.
/// [handledId] is the id after relay handling (what is actually dialled).
Future<String?> nemoConnectPolicyError(String rawId, String handledId) async {
  if (!nemoOutboundEnabled()) {
    return 'Outgoing connections are disabled by TBF policy';
  }
  final exeLocked = await nemoExeServerSettingsLocked();
  if (_idUsesPublicServer(rawId) && (exeLocked || nemoCompanyNetworkOnly())) {
    return 'Public network access is disabled by TBF company network mode';
  }
  if (nemoCompanyNetworkOnly() &&
      !exeLocked &&
      _opt('custom-rendezvous-server').isEmpty) {
    return 'Company network only requires an ID server';
  }
  if (!nemoOutboundTargetAllowed(handledId)) {
    return 'Target is not allowed by TBF policy';
  }
  return null;
}
