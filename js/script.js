var txt = 'Penetration tester · 2 years in offensive security · C / ASM / Python';

document.addEventListener('DOMContentLoaded', function() {
    writeQuote();
    checkDarkMode(); 
    tidyCodeBlocks();
    colorizeCode();
    addCopyButtons();
    labelMoreButtons();
});

function writeQuote() {
    var quote = document.getElementById("quote");
    if (quote) {
        quote.textContent = txt;
    }
}

function tidyCodeBlocks() {
    document.querySelectorAll(".code pre").forEach(function (pre) {
        var lines = pre.textContent.replace(/\t/g, "    ").split("\n");
        while (lines.length && lines[0].trim() === "") lines.shift();
        while (lines.length && lines[lines.length - 1].trim() === "") lines.pop();
        var indent = Infinity;
        lines.forEach(function (line) {
            if (line.trim() !== "") {
                indent = Math.min(indent, line.match(/^ */)[0].length);
            }
        });
        if (!isFinite(indent)) indent = 0;
        pre.textContent = lines.map(function (line) {
            return line.slice(indent).replace(/\s+$/, "");
        }).join("\n");
    });
}

function escapeHtml(t) {
    return t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function tok(cls, t) {
    return '<span class="t-' + cls + '">' + escapeHtml(t) + '</span>';
}

var PROMPT_RE = /^(\s*(?:(?:\([\w.-]+\)\s+)?[\w.-]+@[\w.-]+:[^$#\n]*[$#]|[$#]|\[0x[0-9a-fA-F]+\]>|In \[\d+\]:|>>>)\s+)/;

var IP_RE = /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?(:\d+)?$/;

function colorCommand(text) {
    var m = text.match(PROMPT_RE);
    var html = "";
    var rest = text;
    if (m) {
        html += tok("prompt", m[1]);
        rest = text.slice(m[1].length);
    }
    var parts = rest.match(/'[^']*'|"[^"]*"|\s+|[^\s'"]+/g) || [];
    var expectCmd = true;
    var inComment = false;
    parts.forEach(function (w) {
        if (/^\s+$/.test(w)) { html += w; return; }
        if (/^['"]/.test(w)) { html += tok("str", w); expectCmd = false; return; }
        if (w.charAt(0) === "#" && html.indexOf("t-comment") === -1) { inComment = true; }
        if (inComment) { html += tok("comment", w); return; }
        if (w === "|" || w === "&&" || w === ";" || w === ">" || w === ">>") {
            html += tok("op", w); expectCmd = (w !== ">" && w !== ">>"); return;
        }
        if (expectCmd) {
            html += tok("cmd", w);
            expectCmd = (w === "sudo");
            return;
        }
        if (/^--?[\w-]/.test(w)) { html += tok("flag", w); return; }
        if (IP_RE.test(w) || /^\d+$/.test(w)) { html += tok("num", w); return; }
        if (w.indexOf("/") !== -1) { html += tok("path", w); return; }
        html += escapeHtml(w);
    });
    return html;
}

var GOOD = /(Cracked|Success|Pwn3d!|\[\+\])/;
var BAD = /\b(Exhausted|ERROR|Error|error|FAILED|Failed|failed|denied|Denied|KDC_ERR_[A-Z_]+|eRR-[A-Z-]+)\b/;

function colorOutputLine(line) {
    var html = escapeHtml(line);
    html = html.replace(/^(\s*[A-Za-z][\w .\-]*?(?:\.{2,})?:)(?=\s)/, '<span class="t-key">$1</span>');
    html = html.replace(/(\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d+)?\b)/g, '<span class="t-num">$1</span>');
    html = html.replace(/(^|[\s(\[])(0x[0-9a-fA-F]{6,})\b/g, '$1<span class="t-addr">$2</span>');
    html = html.replace(/(\b(?:sym|str|entry|obj|reloc|fcn|loc)\.[\w.]+)/g, '<span class="t-sym">$1</span>');
    html = html.replace(/(\s;(?:[^<]|<(?!span))*)$/, '<span class="t-comment">$1</span>');
    html = html.replace(/(&lt;--.*)$/, '<span class="t-good">$1</span>');
    html = html.replace(new RegExp(BAD.source, "g"), '<span class="t-bad">$1</span>');
    html = html.replace(new RegExp(GOOD.source, "g"), '<span class="t-good">$1</span>');
    html = html.replace(/(\$krb5\w+\$.*)$/, '<span class="t-hash">$1</span>');
    html = html.replace(/^(\s*\|=*&gt;)(\s*)([\w .-]+:)?/, function (all, mark, sp, key) {
        return '<span class="t-prompt">' + mark + '</span>' + sp + (key ? '<span class="t-key">' + key + '</span>' : '');
    });
    return html;
}

var C_KW = /\b(int|char|void|return|if|else|for|while|unsigned|long|short|const|static|struct|sizeof|NULL|size_t|EXIT_SUCCESS|EXIT_FAILURE)\b/g;

function colorCLine(line) {
    var html = escapeHtml(line);
    if (/^\s*#/.test(line)) {
        return '<span class="t-flag">' + html + '</span>';
    }
    var parts = html.split(/("(?:[^"\\]|\\.)*")/);
    return parts.map(function (p, i) {
        if (i % 2) return '<span class="t-str">' + p + '</span>';
        return p.replace(C_KW, '<span class="t-cmd">$1</span>')
                .replace(/\b(\d+)\b/g, '<span class="t-num">$1</span>');
    }).join("");
}

function colorizeCode() {
    document.querySelectorAll(".code .command p").forEach(function (p) {
        p.innerHTML = colorCommand(p.textContent);
    });
    document.querySelectorAll(".code .output pre").forEach(function (pre) {
        var lang = pre.getAttribute("data-lang");
        var fn = lang === "c" ? colorCLine : colorOutputLine;
        var hl = (pre.getAttribute("data-hl") || "").split(",").map(Number);
        pre.innerHTML = pre.textContent.split("\n").map(function (line, i) {
            var h = fn(line);
            return hl.indexOf(i + 1) !== -1 ? '<span class="hl-line">' + h + '</span>' : h;
        }).join("\n");
    });
}

function addCopyButtons() {
    document.querySelectorAll(".code").forEach(function (block) {
        var commands = block.querySelectorAll(".command");
        if (!commands.length || !navigator.clipboard || block.classList.contains("terminal")) return;
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "copy-btn";
        btn.textContent = "copy";
        btn.setAttribute("aria-label", "Copy command");
        btn.addEventListener("click", function () {
            var text = Array.prototype.map.call(commands, function (c) {
                return c.textContent.trim()
                    .replace(PROMPT_RE, "");
            }).join("\n");
            navigator.clipboard.writeText(text).then(function () {
                btn.textContent = "copied";
                setTimeout(function () { btn.textContent = "copy"; }, 1500);
            });
        });
                var wrap = document.createElement("div");
        wrap.className = "code-wrap";
        block.parentNode.insertBefore(wrap, block);
        wrap.appendChild(block);
        wrap.appendChild(btn);
    });
}

function labelMoreButtons() {
    document.querySelectorAll("#button-more").forEach(function (btn) {
        btn.value = "Read more \u2192";
        btn.addEventListener("click", function () {
            btn.value = btn.value.indexOf("more") !== -1 ? "Show less \u2191" : "Read more \u2192";
        });
    });
}

function myFunction() {
    var element = document.body;
    var button = document.getElementById("dark"); 
    element.classList.toggle("dark-mode");
    
    if (element.classList.contains("dark-mode")) {
        localStorage.setItem("darkMode", "enabled");
        document.getElementById("profileImg").src = "assets/general/asx.webp"; 
        button.textContent = "1"; 
    } else {
        localStorage.setItem("darkMode", "disabled");
        document.getElementById("profileImg").src = "assets/general/asx.png"; 
        button.textContent = "0"; 
    }
}

function checkDarkMode() {
    if (localStorage.getItem("darkMode") === "enabled") {
        document.body.classList.add("dark-mode");
        document.getElementById("profileImg").src = "assets/general/asx.webp"; 
        document.getElementById("dark").textContent = "1"; 
    } else {
        document.getElementById("dark").textContent = "0"; 
    }
}

const buttons = document.querySelectorAll('input[type=button]');
const totalButtons = buttons.length;

buttons.forEach((button, index) => {
    const reverseIndex = totalButtons - index;
    button.addEventListener("click", function() {
        const showMore = document.getElementById(`show-more-${reverseIndex}`);
        if (showMore) {
            showMore.style.display = showMore.style.display === "block" ? "none" : "block";
        }
    });
});
