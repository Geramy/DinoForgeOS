import 'package:flutter/material.dart';
import 'forge_client.dart';

void main() => runApp(const DinoForgeInstallerApp());

class DinoForgeInstallerApp extends StatelessWidget {
  const DinoForgeInstallerApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'DinoForgeOS Installer',
      theme: ThemeData.dark(useMaterial3: true).copyWith(
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF00C2A8),
          brightness: Brightness.dark,
        ),
      ),
      home: const InstallerWizardPage(),
    );
  }
}

class InstallerWizardPage extends StatefulWidget {
  const InstallerWizardPage({super.key});

  @override
  State<InstallerWizardPage> createState() => _InstallerWizardPageState();
}

class _InstallerWizardPageState extends State<InstallerWizardPage> {
  final _client = ForgeClient();
  int _step = 0;
  String _status = 'Ready to probe hardware via forge-daemon';
  String _manifestToml = '';
  Map<String, dynamic>? _probed;
  bool _exclusivePinning = true;
  bool _rebarSparse = true;
  bool _vppProtocolStudio = true;
  bool _sshRemoteAccess = false;
  String _selectedProfile = 'qemu-x86_64';

  @override
  void initState() {
    super.initState();
    _initDaemon();
  }

  Future<void> _initDaemon() async {
    try {
      await _client.start();
      final res = await _client.probe();
      if (res['ok'] == true) {
        final data = res['data'] as Map<String, dynamic>;
        setState(() {
          _probed = data['manifest'] as Map<String, dynamic>;
          _manifestToml = data['toml'] as String;
          _status = 'Hardware probed successfully.';
        });
      }
    } catch (e) {
      setState(() => _status = 'Start forge-daemon first: $e');
    }
  }

  Future<void> _runForgeBuild() async {
    setState(() => _status = 'Compiling specialized OS image for $_selectedProfile...');
    final res = await _client.build(_selectedProfile);
    setState(() {
      _status = res['ok'] == true
          ? 'Staged ESP + /EFI/REFORGE.EFI at ${res['data']['esp_dir']}'
          : 'Forge error: ${res['error']}';
    });
  }

  @override
  void dispose() {
    _client.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final machine = _probed?['machine'] as Map<String, dynamic>?;
    final cpu = _probed?['cpu'] as Map<String, dynamic>?;

    return Scaffold(
      appBar: AppBar(title: const Text('DinoForgeOS — Compile-at-Install')),
      body: Stepper(
        currentStep: _step,
        onStepContinue: () => setState(() => _step = (_step + 1).clamp(0, 3)),
        onStepCancel: () => setState(() => _step = (_step - 1).clamp(0, 3)),
        steps: [
          Step(
            title: const Text('1. Hardware Probe'),
            content: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Status: $_status'),
                if (machine != null && cpu != null) ...[
                  const SizedBox(height: 8),
                  Text('Machine ID: ${machine['id']} (${machine['arch']})'),
                  Text('CPU Cores: ${cpu['cores']} | Page Size: ${cpu['page_size']} B'),
                  Text('IRQ/IOMMU: ${cpu['irq_chip']} / ${cpu['iommu']}'),
                  Text('BLAKE3 FP: ${(machine['fingerprint_blake3'] as String).substring(0, 24)}...'),
                ],
              ],
            ),
          ),
          Step(
            title: const Text('2. Core Pinning & Offload Fabric'),
            content: Column(
              children: [
                SwitchListTile(
                  title: const Text('Exclusive CoreLease Pinning (NOHZ_FULL)'),
                  value: _exclusivePinning,
                  onChanged: (v) => setState(() => _exclusivePinning = v),
                ),
                SwitchListTile(
                  title: const Text('Sparse Max-ReBAR 64-bit PCIe Allocator'),
                  value: _rebarSparse,
                  onChanged: (v) => setState(() => _rebarSparse = v),
                ),
                SwitchListTile(
                  title: const Text('VPP + Protocol Studio Inline L7 Engine'),
                  value: _vppProtocolStudio,
                  onChanged: (v) => setState(() => _vppProtocolStudio = v),
                ),
                SwitchListTile(
                  title: const Text('Enable Remote Access (SSH Server — Off by Default)'),
                  subtitle: const Text('Requires explicit consent in grants.db; Keys-Only recommended'),
                  value: _sshRemoteAccess,
                  onChanged: (v) => setState(() => _sshRemoteAccess = v),
                ),
              ],
            ),
          ),
          Step(
            title: const Text('3. machine.toml Manifest Preview'),
            content: SizedBox(
              height: 220,
              child: SingleChildScrollView(
                child: SelectableText(
                  _manifestToml.isEmpty ? '# Probing...' : _manifestToml,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                ),
              ),
            ),
          ),
          Step(
            title: const Text('4. Forge & Stage ESP'),
            content: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                DropdownButton<String>(
                  value: _selectedProfile,
                  items: const [
                    DropdownMenuItem(value: 'qemu-x86_64', child: Text('qemu-x86_64')),
                    DropdownMenuItem(value: 'qemu-aarch64', child: Text('qemu-aarch64')),
                    DropdownMenuItem(value: 'apple-m5-max', child: Text('apple-m5-max')),
                    DropdownMenuItem(value: 'amd-strix-halo-395', child: Text('amd-strix-halo-395')),
                  ],
                  onChanged: (v) => setState(() => _selectedProfile = v ?? 'qemu-x86_64'),
                ),
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: _runForgeBuild,
                  icon: const Icon(Icons.build),
                  label: const Text('Forge Specialized Image'),
                ),
                const SizedBox(height: 8),
                Text(_status),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
