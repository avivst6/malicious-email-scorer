// Public URL of the FastAPI server (e.g. the ngrok tunnel to localhost:8000).
var SERVER_BASE_URL = "https://pampered-reclusive-ouch.ngrok-free.dev";

function buildAddOn(e) {
  var messageId = e.gmail.messageId;
  var accessToken = e.gmail.accessToken;
  GmailApp.setCurrentMessageAccessToken(accessToken);

  var message = GmailApp.getMessageById(messageId);
  var sender = message.getFrom();
  var subject = message.getSubject();
  var plainBody = message.getPlainBody();

  var htmlBody = message.getBody();
  var links = [];
  var regex = /href="([^"]*)"/g;
  var match;
  while (match = regex.exec(htmlBody)) {
    links.push(match[1]);
  }

  // The v2 API takes a single text field. Links go on their own lines so the
  // server's URL regex can find them.
  var content = "Subject: " + subject + "\n" +
                "From: " + sender + "\n\n" +
                plainBody + "\n\n" +
                "Links:\n" + links.join("\n");

  var options = {
    "method": "post",
    "contentType": "application/json",
    "payload": JSON.stringify({ "content": content }),
    "headers": { "ngrok-skip-browser-warning": "true" },
    "muteHttpExceptions": true
  };

  var lines = [];

  try {
    var serverResponse = UrlFetchApp.fetch(SERVER_BASE_URL + "/predict", options);
    var code = serverResponse.getResponseCode();
    var text = serverResponse.getContentText();

    if (code >= 400) {
      var detail = "";
      try {
        var errorBody = JSON.parse(text);
        detail = typeof errorBody.detail === "string" ? errorBody.detail : JSON.stringify(errorBody.detail);
      } catch (parseError) {
        detail = text.substring(0, 200);
      }
      lines.push("<b>Server error (HTTP " + code + ")</b>");
      if (detail) {
        lines.push(detail);
      }
    } else {
      var result = JSON.parse(text);
      var verdicts = {
        "safe": "🟢 Safe",
        "suspicious": "🟡 Suspicious – be careful",
        "phishing": "🔴 Likely phishing"
      };
      var level = result.risk_level || (result.is_phishing ? "phishing" : "safe");
      var verdict = verdicts[level] || level;
      lines.push("<b>Score:</b> " + result.phishing_probability + " / 100");
      lines.push("<b>Verdict:</b> " + verdict);
      lines.push("<b>Details:</b><br>" +
                 "NLP model score: " + result.details.nlp_model_score + "<br>" +
                 "Link threat score: " + result.details.link_threat_score);
    }
  } catch (error) {
    lines.push("<b>Could not connect to server</b>");
    lines.push(error.toString());
  }

  var card = CardService.newCardBuilder();
  card.setHeader(CardService.newCardHeader().setTitle("Email Security Scan"));

  var section = CardService.newCardSection();
  for (var i = 0; i < lines.length; i++) {
    section.addWidget(CardService.newTextParagraph().setText(lines[i]));
  }

  card.addSection(section);

  return card.build();
}

function forceAuth() {
  UrlFetchApp.fetch("https://www.google.com");
}
