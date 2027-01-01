import kestrel from "kestrel";

async function main() {
    const device = await kestrel.getRemoteDevice();

    const session = await device.attach("hello");
    await session.setupPeerConnection({
        stunServer: "kestrel.re:1336",
        relays: [
            new kestrel.Relay({
                address: "kestrel.re:1337",
                username: "foo",
                password: "hunter2",
                kind: kestrel.RelayKind.TurnUDP
            }),
            new kestrel.Relay({
                address: "kestrel.re:1338",
                username: "bar",
                password: "hunter3",
                kind: kestrel.RelayKind.TurnTCP
            }),
            new kestrel.Relay({
                address: "kestrel.re:1339",
                username: "baz",
                password: "hunter4",
                kind: kestrel.RelayKind.TurnTLS
            }),
        ]
    });
    console.log("Success!");
}

main()
    .catch(e => {
        console.error(e);
    });
