import kestrel from "kestrel";
import { inspect } from "util";

async function main() {
    const device = await kestrel.getUsbDevice();
    const applications = await device.enumerateApplications({ scope: kestrel.Scope.Full });
    console.log("[*] Applications:", inspect(applications, {
        maxArrayLength: 500,
        depth: 4,
        colors: true
    }));
}

main()
    .catch(e => {
        console.error(e);
    });
