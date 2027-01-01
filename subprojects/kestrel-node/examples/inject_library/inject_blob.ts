/*
 * Compile example.dylib like this:
 * $ clang -shared example.c -o example.dylib
 *
 * Then run:
 * $ node inject_blob.js Twitter example.dylib
 */

import kestrel from "kestrel";
import fs from "fs/promises";

const [target, libraryPath] = process.argv.slice(2);

let device: kestrel.Device | null = null;

async function main() {
    const libraryBlob = await fs.readFile(libraryPath);

    device = await kestrel.getLocalDevice();
    device.uninjected.connect(onUninjected);

    try {
        const id = await device.injectLibraryBlob(target, libraryBlob, "example_main", "w00t");
        console.log("[*] Injected id:", id);
    } catch (e) {
        device.uninjected.disconnect(onUninjected);
        throw e;
    }
}

function onUninjected(id: kestrel.InjecteeID) {
    console.log("[*] onUninjected() id:", id);
    device!.uninjected.disconnect(onUninjected);
}

main()
    .catch(e => {
        console.error(e);
    });
