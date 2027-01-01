import kestrel from "kestrel";
import { inspect } from "util";

async function main() {
    const device = await kestrel.getUsbDevice();

    const deviceinfo = await device.openService("dtx:com.apple.instruments.server.services.deviceinfo");
    const response = await deviceinfo.request({ method: "runningProcesses" });
    console.log(inspect(response, {
        colors: true,
        depth: Infinity,
        maxArrayLength: Infinity
    }));
}

main()
    .catch(e => {
        console.error(e);
    });
