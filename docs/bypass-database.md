# Bypass Database

- **38 JSONP domains** (39 endpoints) — Google (10+), Facebook, Yahoo, Microsoft, GitHub, Wikipedia, Pinterest, Tumblr, Vimeo, SoundCloud, Dailymotion, WordPress, Bing, reCAPTCHA, Cloudflare Turnstile, Mixpanel, Segment, Hotjar, and more
- **11 CDN domains** (29 gadgets) — cdnjs, jsDelivr, unpkg, googleapis, jQuery CDN, BootstrapCDN, BootCSS, Sina, StaticFile, Statically, gitcdn
- **Gadget libraries** — AngularJS template injection, Vue.js template injection, Knockout.js data-bind, Lodash/Underscore template RCE, Handlebars prototype pollution, Dojo/Ember template injection, jQuery selector XSS, jQuery UI dialog XSS
- **14 arbitrary hosting domains** — codepen.io, jsfiddle.net, surge.sh, netlify.app, vercel.app, pages.dev, workers.dev, and more

A source with a path, such as `https://cdnjs.cloudflare.com/ajax/libs/`, is reported when the path still allows a known endpoint or gadget. A source pinned to one safe file is not.

Each JSONP and gadget finding says when its database entry was last checked and whether it worked. "Not confirmed" does not prove an entry is dead, because some need an API key and some sites refuse automated requests. A monthly workflow reports changes, and maintainers can run the check by hand:

```bash
# Report only
python tools/check_bypass_db.py

# Also record the results used in findings
python tools/check_bypass_db.py --update

# Only check entries you just added
python tools/check_bypass_db.py --missing --update
```
