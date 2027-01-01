import kestrel from "kestrel";

async function main() {
    console.log("Local parameters:", await kestrel.querySystemParameters());

    const device = await kestrel.getUsbDevice();
    console.log("USB device parameters:", await device.querySystemParameters());
}

main()
    .catch(e => {
        console.error(e);
    });
