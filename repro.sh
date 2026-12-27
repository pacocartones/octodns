set -x
rm -rf w; mkdir -p w/config w/split w/again; cd w
cat > octodns.yaml <<'Y'
providers:
  config:
    class: octodns.provider.yaml.YamlProvider
    directory: ./config
    escaped_semicolons: false
  split:
    class: octodns.provider.yaml.YamlProvider
    directory: ./split
    split_extension: .
    escaped_semicolons: false
zones:
  example.com.:
    sources: [config]
    targets: [split]
Y
cat > config/example.com.yaml <<'Y'
a:
  type: A
  value: 192.0.2.1
b:
  type: A
  value: 192.0.2.2
Y
octodns-sync --config-file octodns.yaml --doit; echo "exit $?"
ls split/example.com.
sed -i '/^b:/,$d' config/example.com.yaml; cat config/example.com.yaml
echo "== b removed from the source, first sync"
octodns-sync --config-file octodns.yaml --doit; echo "exit $?"
ls split/example.com.
echo "== second sync, nothing changed"
octodns-sync --config-file octodns.yaml --doit; echo "exit $?"
ls split/example.com.
echo "== dump --split over a folder that has b"
octodns-dump --config-file octodns.yaml --output-dir split --split example.com. config; echo "exit $?"
ls split/example.com.
echo "== single file, the same steps"
printf 'b:\n  type: A\n  value: 192.0.2.2\n' > again/example.com.yaml
octodns-dump --config-file octodns.yaml --output-dir again example.com. config; echo "exit $?"
cat again/example.com.yaml
