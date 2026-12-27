# Runs the example commands from the README and saves what they print.
mkdir -p out/demo
(promptmoat gate examples/policy.json examples/calls.jsonl) > out/demo/0.out 2> out/demo/0.err || true
(promptmoat scan examples/review.html) > out/demo/1.out 2> out/demo/1.err || true
(promptmoat measure examples/cases.jsonl) > out/demo/2.out 2> out/demo/2.err || true
(echo 'Great kettle.' | promptmoat wrap 'shop.example/reviews') > out/demo/3.out 2> out/demo/3.err || true
