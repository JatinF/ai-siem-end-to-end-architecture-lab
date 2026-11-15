package lab.siem;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.apache.flink.api.common.eventtime.WatermarkStrategy;
import org.apache.flink.api.common.serialization.SimpleStringSchema;
import org.apache.flink.api.common.state.ListState;
import org.apache.flink.api.common.state.ListStateDescriptor;
import org.apache.flink.api.common.state.ValueState;
import org.apache.flink.api.common.state.ValueStateDescriptor;
import org.apache.flink.api.java.functions.KeySelector;
import org.apache.flink.configuration.Configuration;
import org.apache.flink.configuration.ExternalizedCheckpointRetention;
import org.apache.flink.connector.base.DeliveryGuarantee;
import org.apache.flink.connector.kafka.sink.KafkaRecordSerializationSchema;
import org.apache.flink.connector.kafka.sink.KafkaSink;
import org.apache.flink.connector.kafka.source.KafkaSource;
import org.apache.flink.connector.kafka.source.enumerator.initializer.OffsetsInitializer;
import org.apache.flink.streaming.api.datastream.SingleOutputStreamOperator;
import org.apache.flink.streaming.api.environment.StreamExecutionEnvironment;
import org.apache.flink.streaming.api.functions.KeyedProcessFunction;
import org.apache.flink.util.Collector;
import org.apache.flink.util.OutputTag;

/** Checkpointed password-spray window. Threshold 5 and window 600 match the YAML rule. */
public final class SprayJob {
    static final ObjectMapper MAPPER = new ObjectMapper();
    static final long WINDOW_SECONDS = 600L;
    static final int SPRAY_USERS = 5;

    private SprayJob() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 5) {
            throw new IllegalArgumentException(
                "expected bootstrap, events topic, findings topic, progress topic, group id"
            );
        }
        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        env.setParallelism(1);
        env.enableCheckpointing(5000L);
        env.getCheckpointConfig()
            .setExternalizedCheckpointRetention(
                ExternalizedCheckpointRetention.RETAIN_ON_CANCELLATION
            );
        KafkaSource<String> source = KafkaSource.<String>builder()
            .setBootstrapServers(args[0])
            .setTopics(args[1])
            .setGroupId(args[4])
            .setStartingOffsets(OffsetsInitializer.earliest())
            .setValueOnlyDeserializer(new SimpleStringSchema())
            .build();
        SingleOutputStreamOperator<String> findings = env
            .fromSource(source, WatermarkStrategy.noWatermarks(), "events")
            .uid("events")
            .keyBy(new SourceKey())
            .process(new SprayProcess())
            .uid("spray");
        findings.sinkTo(sink(args[0], args[2])).uid("findings-sink");
        findings.getSideOutput(SprayProcess.PROGRESS).sinkTo(sink(args[0], args[3])).uid("progress-sink");
        env.execute("siem-spray");
    }

    static KafkaSink<String> sink(String bootstrap, String topic) {
        return KafkaSink.<String>builder()
            .setBootstrapServers(bootstrap)
            .setDeliveryGuarantee(DeliveryGuarantee.AT_LEAST_ONCE)
            .setRecordSerializer(
                KafkaRecordSerializationSchema.builder()
                    .setTopic(topic)
                    .setValueSerializationSchema(new SimpleStringSchema())
                    .build()
            )
            .build();
    }

    static final class SourceKey implements KeySelector<String, String> {
        @Override
        public String getKey(String value) throws Exception {
            try {
                return MAPPER.readTree(value).path("src_ip").asText("unknown");
            } catch (Exception ex) {
                return "unknown";
            }
        }
    }

    static final class SprayProcess extends KeyedProcessFunction<String, String, String> {
        static final OutputTag<String> PROGRESS = new OutputTag<String>("progress") {};

        private transient ListState<String> rows;
        private transient ValueState<Boolean> emitted;

        @Override
        public void open(Configuration parameters) {
            rows = getRuntimeContext().getListState(new ListStateDescriptor<>("rows", String.class));
            emitted = getRuntimeContext().getState(new ValueStateDescriptor<>("emitted", Boolean.class));
        }

        @Override
        public void processElement(String value, Context context, Collector<String> out) throws Exception {
            JsonNode node;
            try {
                node = MAPPER.readTree(value);
            } catch (Exception ex) {
                return;
            }
            if (!"login".equals(node.path("action").asText()) || !"failure".equals(node.path("outcome").asText())) {
                return;
            }
            String eventId = node.path("event_id").asText("");
            String user = node.path("user").asText("");
            String srcIp = node.path("src_ip").asText("");
            String tenant = node.path("tenant_id").asText("");
            long epoch = node.path("epoch").asLong(Long.MIN_VALUE);
            if (eventId.isEmpty() || user.isEmpty() || srcIp.isEmpty() || epoch == Long.MIN_VALUE) {
                return;
            }
            List<String> kept = new ArrayList<>();
            Iterable<String> current = rows.get();
            if (current != null) {
                for (String row : current) {
                    String[] parts = row.split("\t", 3);
                    long rowEpoch = Long.parseLong(parts[0]);
                    if (epoch - rowEpoch <= WINDOW_SECONDS && !parts[2].equals(eventId)) {
                        kept.add(row);
                    }
                }
            }
            kept.add(epoch + "\t" + user + "\t" + eventId);
            rows.update(kept);
            Set<String> users = new LinkedHashSet<>();
            List<String> evidence = new ArrayList<>();
            for (String row : kept) {
                String[] parts = row.split("\t", 3);
                users.add(parts[1]);
                evidence.add(parts[2]);
            }
            boolean already = Boolean.TRUE.equals(emitted.value());
            if (users.size() >= SPRAY_USERS && !already) {
                emitted.update(true);
                ObjectNode finding = MAPPER.createObjectNode();
                finding.put("kind", "finding");
                finding.put("rule_id", "password_spray");
                finding.put("src_ip", srcIp);
                finding.put("tenant_id", tenant);
                finding.put("distinct_users", users.size());
                var ids = finding.putArray("evidence_event_ids");
                for (String id : evidence) {
                    ids.add(id);
                }
                out.collect(MAPPER.writeValueAsString(finding));
            }
            ObjectNode progress = MAPPER.createObjectNode();
            progress.put("kind", "progress");
            progress.put("src_ip", srcIp);
            progress.put("distinct_users", users.size());
            progress.put("emitted", users.size() >= SPRAY_USERS);
            context.output(PROGRESS, MAPPER.writeValueAsString(progress));
        }
    }
}
