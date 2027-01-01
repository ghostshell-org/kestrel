import kestrel from "kestrel";

let deviceManager: kestrel.DeviceManager | null = null;

async function main() {
    deviceManager = kestrel.getDeviceManager();

    deviceManager.added.connect(onAdded);
    deviceManager.removed.connect(onRemoved);
    deviceManager.changed.connect(onChanged);

    process.on("SIGTERM", stop);
    process.on("SIGINT", stop);

    const devices = await deviceManager.enumerateDevices();
    console.log("[*] Called enumerateDevices() =>", devices);
}

function stop() {
    deviceManager!.added.disconnect(onAdded);
    deviceManager!.removed.disconnect(onRemoved);
    deviceManager!.changed.disconnect(onChanged);
}

function onAdded(device: kestrel.Device) {
    console.log("[*] Added:", device);
}

function onRemoved(device: kestrel.Device) {
    console.log("[*] Removed:", device);
}

function onChanged() {
    console.log("[*] Changed");
}

main()
    .catch(e => {
        console.error(e);
    });
