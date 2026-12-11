# TryHackMe: OWASP Top 10 2025, A05 Injection (SSTI to RCE)

**Vulnerability:** Server-Side Template Injection (SSTI) in a Jinja2 (Python) application, leading to OS command execution
**Tools:** Firefox DevTools, Burp Suite
**Flag:** `THM{...REDACTED...}`

---

## Summary

The application takes user input from a form and renders it **as part of the template** instead of passing it in as data. Because of this, Jinja2 evaluates any `{{ ... }}` expression in the input. Using Python introspection from a built-in template object, it is possible to reach the `os` module and run shell commands on the server.

## Methodology

### 1. Find where input is reflected

- Submitted `hello` in the form and found it echoed back in the response.
- Any value that comes back in the page is a candidate for SSTI.

### 2. Confirm template evaluation

| Payload | Response | Meaning |
|---|---|---|
| `{{7*7}}` | `49` | Input is evaluated, so SSTI is confirmed |
| `{{7*'7'}}` | `7777777` | Python string repetition, so the engine is **Jinja2** (Twig would return `49`) |

### 3. Get command execution

```
{{ lipsum.__globals__.os.popen('id').read() }}
```

The response contained `uid=...` output, which proves commands run on the server.

### 4. Find and read the flag

Swap the command inside `popen('...')`:

- `pwd`: current folder
- `ls -la`: list files
- `cat flag.txt`: read the flag

## How the payload works

The payload is built backwards from the goal: *"I need the `os` module, but templates don't allow `import`."*

| Piece | What it is | Why it's used |
|---|---|---|
| `{{ ... }}` | Jinja2 expression tags | The expression is evaluated and its result printed |
| `lipsum` | Built-in Jinja2 global function (`generate_lorem_ipsum`) | Available in every template by default |
| `.__globals__` | Attribute every Python function has | The globals dict of the module that defined it (`jinja2.utils`) |
| `.os` | `jinja2.utils` does `import os` | So `os` is in that dict; Jinja2 lets `dict.key` work like `dict['key']` |
| `.popen('id')` | Runs a shell command | Returns an object holding the command's output, like an open file |
| `.read()` | Reads that output as a string | Which `{{ }}` then prints on the page |

**Alternative chains**

- `cycler.__init__.__globals__.os.popen('id').read()`: same idea, through a class method.
- `''.__class__.__mro__[1].__subclasses__()`: goes from a string to `object` and lists all loaded classes, so you can search for `subprocess.Popen`. Longer, but works on any Python template engine.
- If `.` or `_` is filtered, use `|attr('__globals__')`.

## Sending the payload

The form sends a **POST** request with one body parameter, `payload`. Both methods below change that parameter's value and resend the request.

### Method 1: Firefox DevTools (Edit and Resend)

**Find the request**

1. Open the lab site in Firefox.
2. Press **F12** to open DevTools, then click the **Network** tab.
3. Click the **gear icon** in the Network toolbar and tick **Persist Logs**, so requests stay listed after the page reloads.
4. Click the **trash-can icon** to clear the list.
5. Type `hello` into the input box on the page and submit the form.
6. In the Network list, click the row with Method **POST** and status **200**.

**Look at what was sent and returned**

7. In the details pane, open **Request**. It shows the body parameter: `payload: hello`.
8. Open **Response** and find `hello` in the returned page. This confirms the input is reflected.

**Edit and resend**

9. Right-click the POST row and choose **Edit and Resend**.
10. In the **Body** box at the bottom of the editing panel, change the value:
    ```
    payload={{7*7}}
    ```
11. Click **Send**. Click the new row that appears and open **Response**. Seeing `49` confirms SSTI.
12. Repeat steps 9–11 with `payload={{7*'7'}}`. Getting `7777777` confirms Jinja2.
13. Repeat with the command execution payload:
    ```
    payload={{ lipsum.__globals__.os.popen('id').read() }}
    ```
    The `uid=...` output in the Response confirms RCE.
14. Change only the command inside `popen('...')` to `pwd`, `ls -la` and `cat flag.txt`.

**Notes**

- In Chrome there is no Edit and Resend. Instead, right-click the request, choose **Copy → Copy as fetch**, paste it into the **Console**, change the value and press Enter.
- For a GET form, you can simply change `?param=...` in the address bar.

### Method 2: Burp Suite (Repeater)

**Set up the proxy**

1. Start Burp Suite and open **Proxy → Intercept**.
2. Click **Open browser** to use Burp's built-in browser. It's already set up to go through Burp. (To use Firefox instead, set its proxy to `127.0.0.1:8080`.)
3. Go to the lab site in that browser.

**Capture the request**

4. Turn **Intercept on**.
5. Type `hello` into the form and submit it. Burp catches the POST request before it reaches the server.
6. Right-click the request and choose **Send to Repeater** (Ctrl+R).
7. Click **Forward**, then turn **Intercept off** so the browser keeps working normally.
   - Alternative: leave Intercept off, submit the form, find the request under **Proxy → HTTP history** and send it to Repeater from there.

**Test in Repeater**

8. Open the **Repeater** tab. The request is on the left, and the body's last line is `payload=hello`.
9. Change it to `payload={{7*7}}` and click **Send**. Find `49` in the **Response** pane on the right. Use the search box under the response.
10. Change it to `payload={{7*'7'}}` and click **Send**. `7777777` means Jinja2.
11. Change it to the command execution payload and click **Send**:
    ```
    payload={{ lipsum.__globals__.os.popen('id').read() }}
    ```
12. Change only the command inside `popen('...')` to `pwd`, `ls -la` and `cat flag.txt`.

**Why Repeater is faster**

- You edit and resend in one place, with the request and response side by side.
- The **`<` and `>`** arrows step back and forward through everything you sent.
- **Ctrl+U** URL-encodes the selected text. Use it for characters that have special meanings in form data: `&` (starts a new parameter), `+` (becomes a space) and `#`.
- You can open several Repeater tabs to keep different payloads separate.

## Root cause and fix

**Vulnerable pattern (Flask/Jinja2):**

```python
# User input becomes part of the template source
return render_template_string("<p>Hello " + user_input + "</p>")
```

**Fixed:**

```python
# User input is passed as data and auto-escaped
return render_template_string("<p>Hello {{ name }}</p>", name=user_input)
```

**Defences**

- Never build template source from user input; pass input as template variables.
- If users genuinely need to write templates, use Jinja2's `SandboxedEnvironment`.
- Run the app as a low-privilege user, so command execution has limited impact.
- Detection: alert on template syntax (`{{`, `__globals__`, `__class__`) in request parameters, and on the web app process starting shells (`sh`, `bash`).

## Related: classic command injection

SSTI here *led to* command execution. Classic command injection is different: the app builds a shell command from your input (e.g. `ping -c 1 <input>`). Test it with shell separators plus a harmless command:

| Separator | Example |
|---|---|
| `;` | `127.0.0.1; id` |
| `&&` | `127.0.0.1 && id` |
| `\|\|` | `x \|\| id` |
| `\|` | `127.0.0.1 \| id` |
| `$()` | `127.0.0.1$(id)` |
| newline | `127.0.0.1%0aid` |

If nothing is shown in the response (blind), use `; sleep 5` and look for a delay. The fix is to avoid the shell entirely: use `subprocess.run([...])` without `shell=True`, and validate input with an allow-list.

## Key takeaway

> Jinja2 SSTI to RCE works by walking Python's introspection: a template global function, then its `__globals__`, then a module that imported `os`, then `popen`. The fix is never to render user input as the template itself.
