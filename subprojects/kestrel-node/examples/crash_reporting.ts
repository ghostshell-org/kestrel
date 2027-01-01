import kestrel from "kestrel";

async function main() {
    const device = await kestrel.getUsbDevice();
    device.processCrashed.connect(onProcessCrashed);

    const session = await device.attach("Hello");
    session.detached.connect(onSessionDetached);

    console.log("[*] Ready");
}

function onProcessCrashed(crash: kestrel.Crash) {
    console.log("[*] onProcessCrashed() crash:", crash);
    console.log(crash.report);
}

function onSessionDetached(reason: kestrel.SessionDetachReason, crash: kestrel.Crash | null) {
    console.log("[*] onDetached() reason:", reason, "crash:", crash);
}

main()
    .catch(e => {
        console.error(e);
    });
