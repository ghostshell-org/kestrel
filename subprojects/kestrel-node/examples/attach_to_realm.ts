import kestrel, { TargetProcess } from "kestrel";

const processName = process.argv[2];

const source = `
send({ pid: Process.id, arch: Process.arch });
`;

async function main() {
    const device = await kestrel.getUsbDevice();
    await probeRealm(device, processName, kestrel.Realm.Native);
    await probeRealm(device, processName, kestrel.Realm.Emulated);
}

async function probeRealm(device: kestrel.Device, target: TargetProcess, realm: kestrel.Realm) {
    const session = await device.attach(target, { realm });

    const script = await session.createScript(source);
    script.message.connect(message => {
        console.log(`[Realm: ${realm}] Message:`, message);
        script.unload();
    });
    await script.load();
    console.log(`[Realm: ${realm}] Script loaded`);
}

main()
    .catch(e => {
        console.error(e);
    });
