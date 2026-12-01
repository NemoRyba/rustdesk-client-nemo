// TBFDesk: the full-window gates in front of the home page (FLUTTER-PORT A1, A2, A4, A19).
// Port of nemoEnforceLogin / nemoDevKeyGateCard / nemoClaimGateCard / the login gate in
// App.render (src/ui/index.tis).
//
// Order, as in Sciter: no valid device key -> provisioning card; key present but the
// pairing is pending / refused -> claim card; server requires sign-in and nobody is
// signed in -> sign-in page; otherwise the real home page. Re-checked every 3 s (the key
// can be provisioned by the service, a claim flips when the administrator acts) and at
// once after an import (nemoGateRefresh) or a sign-in / sign-out (userName).

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/nemo_import_dialog.dart';
import 'package:flutter_hbb/common/widgets/nemo_login.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

const Color kNemoAccent = Color(0xFF0B7285);

enum _NemoGateState { none, noKey, claimPending, claimDenied, removed, login }

/// TBFDesk 1.4.28: true while a gate covers the desktop main window. Sciter's App.render
/// then shows nothing but the gate card (no settings dialog), so desktop_tab_page.dart
/// hides the tab bar's Settings icon, refuses to open the Settings tab and closes an
/// open one. Desktop only (requireDeviceKey): the phone keeps Settings outside the gate.
final RxBool nemoGateActive = false.obs;

/// TBFDesk 1.4.28: Sciter's nemoIsLoggedIn() tests the stored access_token. The policy
/// poll's stale-session self-heal clears that token (not userName) when the server no
/// longer knows the session, and the sign-in gate must come back then.
bool _nemoSignedIn() =>
    gFFI.userModel.isLogin &&
    bind.mainGetLocalOption(key: 'access_token').isNotEmpty;

_NemoGateState _currentGate({bool requireDeviceKey = true}) {
  // Mobile (FLUTTER-PORT §10 mobile 1): fleet is optional, a phone without a device key
  // is a normal standalone client; the claim and sign-in gates still apply.
  if (!bind.mainNemoDeviceKeyPresent()) {
    return requireDeviceKey ? _NemoGateState.noKey : _NemoGateState.none;
  }
  final claim = bind.mainNemoClaimStatus().trim();
  if (claim == 'pending') return _NemoGateState.claimPending;
  if (claim == 'denied') return _NemoGateState.claimDenied;
  // TBFDesk 1.4.28: the server sent a signed "removed" notice for this machine
  // (nemo_management_client::verify_removed_notice): desktop and Android alike.
  if (claim == 'removed') return _NemoGateState.removed;
  if (nemoLoginRequired() && !_nemoSignedIn()) {
    return _NemoGateState.login;
  }
  return _NemoGateState.none;
}

class NemoGate extends StatefulWidget {
  final Widget child;

  /// false on mobile: without a device key the app runs as a standalone client.
  final bool requireDeviceKey;

  const NemoGate({Key? key, required this.child, this.requireDeviceKey = true})
      : super(key: key);

  @override
  State<NemoGate> createState() => _NemoGateState2();
}

class _NemoGateState2 extends State<NemoGate> {
  Timer? _timer;
  late _NemoGateState _gate;
  // TBFDesk 1.4.28: the value last handed to nemoGateActive (desktop only).
  bool? _publishedGated;
  // TBFDesk 1.4.28: the previous 3 s tick already saw userName without an access_token.
  bool _staleLoginSeen = false;
  bool _resettingLogin = false;

  @override
  void initState() {
    super.initState();
    _gate = _currentGate(requireDeviceKey: widget.requireDeviceKey);
    _timer = Timer.periodic(const Duration(seconds: 3), (_) {
      _dropStaleLogin();
      _recheck();
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  // Re-render on a transition only.
  void _recheck() {
    if (!mounted) return;
    final g = _currentGate(requireDeviceKey: widget.requireDeviceKey);
    if (g != _gate) setState(() => _gate = g);
  }

  // TBFDesk 1.4.28: Sciter's account display follows access_token, so once the poll's
  // self-heal drops the token the user shows as signed out. Here userName must be
  // cleared too (account bar, Logout, address book). Only on the second consecutive
  // tick: a sign-in sets userName (getLoginResponseFromAuthBody) just before
  // nemoSealedLogin stores the token, and that must not be undone.
  void _dropStaleLogin() {
    if (!mounted) return;
    if (nemoSignInInFlight) {
      _staleLoginSeen = false;
      return;
    }
    final stale = gFFI.userModel.isLogin &&
        bind.mainGetLocalOption(key: 'access_token').isEmpty;
    if (!stale) {
      _staleLoginSeen = false;
      return;
    }
    if (!_staleLoginSeen) {
      _staleLoginSeen = true;
      return;
    }
    if (_resettingLogin) return;
    _staleLoginSeen = false;
    _resettingLogin = true;
    gFFI.userModel
        .reset(resetOther: true)
        .whenComplete(() => _resettingLogin = false);
  }

  // TBFDesk 1.4.28: hand the desktop gate state to the tab bar after the frame. Its Obx
  // is outside this subtree and must not be marked dirty during this build.
  void _publishGated(bool gated) {
    if (!widget.requireDeviceKey || _publishedGated == gated) return;
    _publishedGated = gated;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || _publishedGated == null) return;
      nemoGateActive.value = _publishedGated!;
    });
  }

  @override
  Widget build(BuildContext context) {
    return Obx(() {
      // Subscribe: an import or a sign-in/-out re-evaluates immediately.
      nemoGateRefresh.value;
      gFFI.userModel.userName.value;
      _gate = _currentGate(requireDeviceKey: widget.requireDeviceKey);
      final gated = _gate != _NemoGateState.none;
      _publishGated(gated);
      // The real home page stays MOUNTED behind a gate -- not painted, no pointer, no
      // keyboard focus (nothing behind the gate is usable), but its initState runs. On
      // desktop it registers the main window's multi-window handler, which session
      // windows call (open a display in its own window, window info, ...). Without it a
      // session started by link / command line while the gate shows lost those features
      // ("windows" display mode opened no second window).
      return Stack(fit: StackFit.expand, children: [
        ExcludeFocus(
          excluding: gated,
          child: IgnorePointer(
            ignoring: gated,
            child: Offstage(
              offstage: gated,
              child: TickerMode(enabled: !gated, child: widget.child),
            ),
          ),
        ),
        if (gated) _gateWidget(),
      ]);
    });
  }

  Widget _gateWidget() {
      switch (_gate) {
        case _NemoGateState.none:
          return const SizedBox.shrink();
        case _NemoGateState.login:
          return NemoLoginPage(required: true, onLoggedIn: _recheck);
        case _NemoGateState.noKey:
          return _NemoGateCard(
            heading: translate('This device is not set up yet'),
            text:
                '${translate('A device key issued by your TBFDesk server is required before this client can be used.')}\n'
                '${translate('Your administrator can give you a setup string instead, which also fills in the server addresses.')}',
            primary: true,
          );
        case _NemoGateState.claimPending:
          return _NemoGateCard(
            heading: translate('Waiting for approval by your administrator'),
            text: translate(
                'This device has asked to be registered with its device key. Your administrator has to confirm it once; this screen clears by itself within a minute of that.'),
            primary: false,
          );
        case _NemoGateState.claimDenied:
          return _NemoGateCard(
            heading: translate('This device was not approved'),
            text: translate(
                'Your administrator refused this device key. Ask them to clear the request or to issue a new key for this machine.'),
            primary: false,
          );
        case _NemoGateState.removed:
          return _NemoGateCard(
            heading: translate('This computer was removed from TBFDesk'),
            text: translate(
                'This computer was removed from TBFDesk by your administrator. Import a new setup string to use it again.'),
            primary: true,
          );
      }
  }
}

/// TBFDesk 1.4.28: "Version <x.y.z>" above "Build <commit> <date> <UI>", so the installed
/// version can be compared at a glance. (The retired Sciter UI showed only "Build <id>".)
Widget nemoVersionAndBuild(String buildId, TextStyle style) {
  return Tooltip(
    message: translate(
        'The installed version and the exact running build (git commit and date).'),
    child: FutureBuilder<String>(
      future: bind.mainGetVersion(),
      builder: (context, snap) {
        final version = snap.data ?? '';
        return Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (version.isNotEmpty)
              Text('${translate('Version')} $version', style: style),
            Text('Build $buildId', style: style),
          ],
        );
      },
    ),
  );
}

/// Small grey "Version" + "Build <id>" at the bottom-left of the main window and every gate.
class NemoBuildIdLabel extends StatelessWidget {
  const NemoBuildIdLabel({Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final id = bind.mainGetBuildId();
    if (id.isEmpty) return const SizedBox.shrink();
    return nemoVersionAndBuild(
        id, const TextStyle(fontSize: 10, color: Colors.grey));
  }
}

class _NemoGateCard extends StatelessWidget {
  final String heading;
  final String text;
  final bool primary;

  const _NemoGateCard(
      {required this.heading, required this.text, required this.primary});

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final button = SizedBox(
      width: double.infinity,
      child: primary
          ? ElevatedButton(
              style: ElevatedButton.styleFrom(
                backgroundColor: kNemoAccent,
                foregroundColor: Colors.white,
                padding: const EdgeInsets.symmetric(vertical: 12),
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(6)),
              ),
              onPressed: () => showNemoImportDialog(context),
              child: Text(translate('Import setup string or device key'),
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                      fontSize: 14, fontWeight: FontWeight.bold)),
            )
          : OutlinedButton(
              style: OutlinedButton.styleFrom(
                foregroundColor: kNemoAccent,
                side: const BorderSide(color: kNemoAccent),
                padding: const EdgeInsets.symmetric(vertical: 10),
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(6)),
              ),
              onPressed: () => showNemoImportDialog(context),
              child: Text(translate('Import setup string or device key'),
                  textAlign: TextAlign.center),
            ),
    );
    return Container(
      color: isDark ? null : const Color(0xFFF0F2F5),
      child: Stack(
        children: [
          Center(
            child: SingleChildScrollView(
              child: Container(
                width: 380,
                padding: const EdgeInsets.fromLTRB(42, 40, 42, 40),
                decoration: BoxDecoration(
                  color: isDark ? Theme.of(context).cardColor : Colors.white,
                  border: Border.all(color: const Color(0xFFE2E6EA)),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Text('TBFDesk',
                        style: TextStyle(
                            fontSize: 30,
                            fontWeight: FontWeight.bold,
                            color: kNemoAccent)),
                    const SizedBox(height: 6),
                    Text(heading,
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                            fontSize: 16, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 10),
                    Text(text,
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                            fontSize: 13, color: Color(0xFF667788))),
                    const SizedBox(height: 24),
                    button,
                  ],
                ),
              ),
            ),
          ),
          const Positioned(left: 10, bottom: 6, child: NemoBuildIdLabel()),
        ],
      ),
    );
  }
}
