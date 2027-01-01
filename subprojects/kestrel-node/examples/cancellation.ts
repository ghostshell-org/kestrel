import kestrel from "kestrel";

async function main() {
    const cancellable = new kestrel.Cancellable();

    setTimeout(() => {
        console.log("Cancelling");
        cancellable.cancel();
    }, 2000);

    const device = await kestrel.getDevice("xyz", { timeout: 10000 }, cancellable);
    console.log("[*] Device:", device);
}

main()
    .catch(e => {
        console.error(e);
    });
