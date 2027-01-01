import kestrel from "kestrel";

async function main() {
    const device = await kestrel.getUsbDevice();
    await device.unpair();
}

main()
    .catch(e => {
        console.error(e);
    });
