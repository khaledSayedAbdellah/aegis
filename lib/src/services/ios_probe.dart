import '../config.dart';
import '../l10n/messages.g.dart';
import '../model.dart' show Bilingual;
import '../probe/ios_runner.dart';
import '../probe/ios_target.dart';
import '../probe/network_probe.dart';
import '../probe/probe_model.dart';
import 'tls_relay.dart';

/// Runs an iOS probe for an already resolved target, without terminal I/O.
Future<ProbeOutcome> runIosProbe(
  String path, {
  required IosProbeSelection selection,
  required AegisConfig config,
  required String projectRoot,
  Set<String>? only,
  void Function(String)? log,
}) async {
  if (selection.target == IosTarget.simulator &&
      selection.simulatorId == null) {
    return const ProbeOutcome.skipped(En.iosSimulatorMissing,
        skippedAr: Ar.iosSimulatorMissing);
  }
  return IosProbeRunner(
    // Turning its rule off turns the test off.
    networkTest: config.disabledRules.contains('AEG-R09')
        ? null
        : (device, bundle, directory) async {
            // A Mac that builds for iOS may have no JDK.
            final relay = await TlsRelay.start(
                host: device.host, keytool: null, directory: directory);
            try {
              return await NetworkProbe(device, device, relay,
                      pinnedHosts: config.networkTest.pinnedHosts,
                      flow: AegisConfig.resolve(
                          projectRoot, config.networkTest.flow),
                      appClosed: const Bilingual(
                          En.networkAppClosedIos, Ar.networkAppClosedIos))
                  .run(bundle, log: log);
            } finally {
              await relay.close();
            }
          },
  ).run(
    path,
    controlId: selection.controlId,
    jailbreakId: selection.jailbreakId,
    resignedIpa: selection.resignedIpa,
    simulatorId: selection.simulatorId,
    simulatorApp: selection.simulatorApp,
    projectRoot: projectRoot,
    simulatorFlavor: selection.simulatorFlavor,
    simulatorTarget: selection.simulatorEntryPoint,
    xcodeProject: selection.xcodeProject,
    xcodeScheme: selection.xcodeScheme,
    xcodeConfiguration: selection.xcodeConfiguration,
    only: only,
    log: log,
  );
}
