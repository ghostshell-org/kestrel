import kestrel from "kestrel";
import { inspect } from "util";

async function main() {
    const device = await kestrel.getUsbDevice();
    const processes = await device.enumerateProcesses({ scope: kestrel.Scope.Full });
    console.log("[*] Processes:", inspect(processes, {
        maxArrayLength: 500,
        depth: 4,
        colors: true
    }));
}

main()
    .catch(e => {
        console.error(e);
    });
