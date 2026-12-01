(function () {
    var out = document.getElementById("crackme-out");
    var form = document.getElementById("crackme-form");
    var input = document.getElementById("crackme-in");
    if (!out || !form || !WebAssembly) return;

    var exportsP = WebAssembly.instantiateStreaming
        ? WebAssembly.instantiateStreaming(fetch("playground/licenseChecker.wasm"))
        : fetch("playground/licenseChecker.wasm").then(function (r) { return r.arrayBuffer(); }).then(WebAssembly.instantiate);

    function line(text, cls) {
        var span = document.createElement("span");
        if (cls) span.className = cls;
        span.textContent = text + "\n";
        out.appendChild(span);
    }

    exportsP.then(function (res) {
        var e = res.instance.exports;
        form.addEventListener("submit", function (ev) {
            ev.preventDefault();
            var mem = new Uint8Array(e.memory.buffer);
            var p = e.input_ptr();
            var bytes = new TextEncoder().encode(input.value + "\n").slice(0, 62);
            mem.fill(0, p, p + 64);
            mem.set(bytes, p);
            e.run();
            mem = new Uint8Array(e.memory.buffer);
            var o = e.output_ptr(), i = o;
            while (mem[i]) i++;
            var text = new TextDecoder().decode(mem.slice(o, i)).replace(/\n$/, "");
            text.split("\n").forEach(function (l) {
                var cls = /Correct$/.test(l) && !/Incorrect/.test(l) ? "t-good" : (/Incorrect|Error/.test(l) ? "t-bad" : "");
                line(l, cls);
            });
            var pr = document.createElement("span");
            pr.className = "t-prompt";
            pr.textContent = "asx@cortex:~/reversing$ ";
            out.appendChild(pr);
            line("./licenseChecker", "t-cmd");
            input.value = "";
            input.focus();
        });
    }).catch(function () {
        line("Error: WebAssembly could not be loaded.", "t-bad");
        form.style.display = "none";
    });
})();
