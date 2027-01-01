import kestrel from "kestrel";
import { inspect } from "util";

async function main() {
    const device = await kestrel.getUsbDevice();
    const application = await device.getFrontmostApplication({ scope: kestrel.Scope.Full });
    console.log("[*] Frontmost application:", inspect(application, {
        depth: 3,
        colors: true
    }));
}

main()
    .catch(e => {
        console.error(e);
    });
