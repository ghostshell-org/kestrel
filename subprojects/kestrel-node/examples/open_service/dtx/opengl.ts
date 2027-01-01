import kestrel from "kestrel";

let opengl: kestrel.Service | null = null;

async function main() {
    const device = await kestrel.getUsbDevice();

    opengl = await device.openService("dtx:com.apple.instruments.server.services.graphics.opengl");
    opengl.message.connect(onMessage);
    await opengl.request({ method: "setSamplingRate:", args: [5.0] });
    await opengl.request({ method: "startSamplingAtTimeInterval:", args: [0.0] });
}

function onMessage(message: any) {
    console.log("onMessage:", message);
}

main()
    .catch(e => {
        console.error(e);
    });
