"""Made-up inputs used only by the tests."""
EVENTS = [
    ("Engineering", "Claude", "business", "Find the bug:\nfunction sync(items) {\n  const out = items.map(i => i.sku);\n  return out.sort();\n}"),
    ("Operations", "Gemini", "personal", "Explain how to write a pivot table in a spreadsheet."),
    ("Design", "Claude", "personal", "Suggest colour names that feel like early autumn."),
    ("Product", "Perplexity", "personal", "Write a teaser for Project Heron, our frozen dessert range arriving in April."),
    ("Finance", "ChatGPT", "personal", "What is the difference between accrual and cash accounting?"),
    ("Support", "ChatGPT", "business", "Draft a reply to these customers about the refund delay: mia.cole@example.com, ravi.k@example.com, jo.ashby@example.com"),
    ("HR", "Gemini", "personal", "Rewrite politely. Salary review: grade B moves from INR 840000 to INR 910000, grade C stays at INR 620000."),
    ("Engineering", "Claude", "personal", "Refactor this:\ndef price_for(order):\n    total = sum(i.cost for i in order.items)\n    return total * 0.93\nimport decimal"),
    ("Product", "Quillnook AI", "personal", "Internal only. Summarise these notes: the packaging supplier is late and we may move the review to March."),
    ("Marketing", "ChatGPT", "personal", "Give me five cheerful subject lines for a summer picnic newsletter."),
    ("Engineering", "DeepSeek", "personal", "Why does this upload fail?\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\nregion = ap-south-1"),
    ("Sales", "ChatGPT", "personal", "Sort this customer list by city:\nAsha Raman, asha.raman@example.com, Pune\nVikram Sethi, vikram.sethi@example.com, Delhi\nLena Ortiz, lena.ortiz@example.com, Madrid"),
]
