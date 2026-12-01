// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::text_utils::preprocess_code;
use anyhow::Result;
use model2vec_rs::model::StaticModel;
use rayon::prelude::*;
use std::sync::Arc;

// Get batch size from environment or use default based on CPU count
// This is the batch size passed to model2vec for tokenization batching
fn get_batch_size() -> usize {
    std::env::var("SEMCODE_BATCH_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            // Reasonable batch size for model2vec tokenization
            // Too large causes cache thrashing, too small loses efficiency
            // 128-256 per CPU is a good balance for most systems
            num_cpus::get() * 128
        })
}

#[derive(Clone)]
pub struct CodeVectorizer {
    model: Arc<StaticModel>,
}

impl CodeVectorizer {
    pub async fn new() -> Result<Self> {
        Self::new_with_config(false, None).await
    }

    pub async fn new_with_config(_use_gpu: bool, model_path: Option<String>) -> Result<Self> {
        // model2vec-rs doesn't use GPU acceleration, so we ignore the gpu flag

        // Preserve the 512-token limit for single-input encodes.
        let model = Self::load_model(model_path)
            .await?
            .with_max_length(Some(512));

        tracing::info!("Initialized CodeVectorizer using model2vec-rs");

        Ok(Self {
            model: Arc::new(model),
        })
    }

    async fn load_model(model_path: Option<String>) -> Result<StaticModel> {
        // If a specific model path is provided, use it directly
        if let Some(path) = model_path {
            tracing::info!("Loading model2vec from specified path: {}", path);
            return StaticModel::from_pretrained(&path, None, Some(true), None)
                .map_err(|e| anyhow::anyhow!("Failed to load model from '{}': {}", path, e));
        }

        let model_dir = dirs::cache_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("semcode")
            .join("models");

        std::fs::create_dir_all(&model_dir)?;

        // Try to load from local cache
        let local_model_path = model_dir.join("model2vec");

        if local_model_path.exists() {
            tracing::info!("Loading model2vec from local cache: {:?}", local_model_path);
            return StaticModel::from_pretrained(&local_model_path, None, Some(true), None)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "Failed to load cached model from '{:?}': {}",
                        local_model_path,
                        e
                    )
                });
        }

        // No model found
        Err(anyhow::anyhow!(
            "No model2vec model found. Please specify a model path using --model-path or place a model in {:?}",
            local_model_path
        ))
    }

    pub fn vectorize_code(&self, code: &str) -> Result<Vec<f32>> {
        let processed_code = preprocess_code(code);
        let vector = self.model.encode_single(&processed_code);

        // Verify vector dimension
        if vector.len() != 256 {
            return Err(anyhow::anyhow!(
                "Model returned vector with dimension {}, expected 256. This indicates a model configuration mismatch.",
                vector.len()
            ));
        }

        Ok(vector)
    }

    pub fn vectorize_batch(&self, code_snippets: &[&str]) -> Result<Vec<Vec<f32>>> {
        // For very large batches, process in chunks to manage memory
        let max_chunk_size = 10000;

        if code_snippets.len() > max_chunk_size {
            let mut all_vectors = Vec::new();
            for chunk in code_snippets.chunks(max_chunk_size) {
                let chunk_vectors = self.vectorize_batch_internal(chunk)?;
                all_vectors.extend(chunk_vectors);
            }
            return Ok(all_vectors);
        }

        self.vectorize_batch_internal(code_snippets)
    }

    fn vectorize_batch_internal(&self, code_snippets: &[&str]) -> Result<Vec<Vec<f32>>> {
        // Preprocess all code snippets
        let processed_snippets: Vec<String> = code_snippets
            .par_iter()
            .map(|&code| preprocess_code(code))
            .collect();

        // Use model2vec-rs batch processing with custom batch size and max_length
        let batch_size = get_batch_size();
        let vectors = self
            .model
            .encode_with_args(&processed_snippets, None, batch_size, None);

        // Verify all vectors have the expected dimension
        for (i, vector) in vectors.iter().enumerate() {
            if vector.len() != 256 {
                return Err(anyhow::anyhow!(
                    "Model returned vector {} with dimension {}, expected 256. This indicates a model configuration mismatch.",
                    i, vector.len()
                ));
            }
        }

        Ok(vectors)
    }

    pub fn warmup(&self) -> Result<()> {
        // Warmup the model with a dummy input to initialize caches
        tracing::info!("Warming up the model...");
        let dummy_code = "void dummy_function() { return; }";
        let _ = self.vectorize_code(dummy_code)?;
        tracing::info!("Model warmup complete");
        Ok(())
    }

    /// Get the actual dimension of vectors produced by the model
    pub fn get_model_dimension(&self) -> Result<usize> {
        let test_code = "int main() { return 0; }";
        let processed_code = preprocess_code(test_code);
        let vector = self.model.encode_single(&processed_code);
        Ok(vector.len())
    }

    /// Verify model produces expected dimension and log details
    pub fn verify_model_dimension(&self) -> Result<()> {
        let actual_dim = self.get_model_dimension()?;
        tracing::info!("Model produces {}-dimensional vectors", actual_dim);

        if actual_dim == 256 {
            tracing::info!("✓ Model dimension matches expected 256 dimensions");
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "✗ Model dimension mismatch: expected 256, got {}. Please check your model configuration.",
                actual_dim
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::text_utils::preprocess_code;

    #[test]
    fn test_preprocess_code() {
        let input = r#"
        __attribute__((packed)) struct foo {
            int x;
        };

        // This is a comment
        EXPORT_SYMBOL(foo);

        /* Multi-line
           comment */
        void bar() {
            asm volatile("nop");
        }
        "#;

        let processed = preprocess_code(input);
        assert!(!processed.contains("__attribute__"));
        assert!(!processed.contains("EXPORT_SYMBOL"));
        assert!(!processed.contains("//"));
        assert!(!processed.contains("/*"));
        assert!(!processed.contains("asm volatile"));
    }

    #[test]
    fn test_preprocess_code_preserves_line_structure() {
        let input = r#"if (condition) {
    do_something();
    do_another_thing();
}"#;

        let processed = preprocess_code(input);

        // Should preserve newlines but normalize spaces/tabs
        assert!(processed.contains('\n'), "Should preserve newlines");

        // Should not be collapsed to single line
        assert!(!processed.eq("if (condition) { do_something(); do_another_thing(); }"));

        // Should have basic structure
        assert!(processed.contains("if (condition) {\n"));
        assert!(processed.contains("do_something();\n"));

        println!("Processed: {processed:?}");
    }
}

/// End-to-end vector search over a toy vocabulary, built entirely in
/// memory: no model download, no files, no network.
///
/// The table is crafted so that two texts sharing a distinctive token
/// must rank above texts sharing only filler.  Any misalignment between
/// token ids and embedding rows (the nomic2vec `[UNK]`-insert shape from
/// PR #178, or any future variant) scrambles the rows the words read and
/// flips the ordering, so this guards the whole tokenize-index-pool-rank
/// path, not one incident.
#[cfg(test)]
mod synthetic_vector_tests {
    use super::*;
    use model2vec_rs::model::StaticModel;
    use std::str::FromStr;
    use std::sync::Arc;

    const DIM: usize = 256;
    const UNK: usize = 0;
    const BTRFS: usize = 1;
    const XFS: usize = 2;

    /// Toy Unigram tokenizer: every content word is its own piece, so
    /// segmentation is deterministic and each word reads exactly one row.
    /// With `shifted`, a stray `[UNK]` is inserted at id 1, moving every
    /// later token one id up while the table stays put (the PR #178 shape).
    fn tiny_tokenizer(shifted: bool) -> tokenizers::Tokenizer {
        let mut vocab: Vec<(String, f64)> = vec![
            ("<unk>".to_string(), 0.0),
            ("btrfs".to_string(), -1.0),
            ("xfs".to_string(), -1.0),
            ("extent".to_string(), -1.0),
            ("tree".to_string(), -1.0),
            ("balance".to_string(), -1.0),
            ("repair".to_string(), -1.0),
            ("code".to_string(), -1.0),
        ];
        if shifted {
            vocab.insert(1, ("[UNK]".to_string(), -1.0));
        }
        let pieces: Vec<String> = vocab
            .iter()
            .map(|(piece, score)| format!("[\"{}\",{}]", piece, score))
            .collect();
        let unk_id: usize = vocab.iter().position(|(p, _)| p == "<unk>").unwrap();
        let json = format!(
            concat!(
                "{{\"version\":\"1.0\",\"truncation\":null,\"padding\":null,",
                "\"added_tokens\":[],",
                "\"normalizer\":{{\"type\":\"Lowercase\"}},",
                "\"pre_tokenizer\":{{\"type\":\"Whitespace\"}},",
                "\"post_processor\":null,\"decoder\":null,",
                "\"model\":{{\"type\":\"Unigram\",\"vocab\":[{}],",
                "\"unk_id\":{},\"byte_fallback\":false}}}}"
            ),
            pieces.join(","),
            unk_id
        );
        tokenizers::Tokenizer::from_str(&json).expect("toy tokenizer must parse")
    }

    /// Toy table: `btrfs` and `xfs` read orthogonal rows, every other
    /// content word reads the same filler row, `<unk>` reads zeros.
    /// 256 columns so the production dimension check passes untouched.
    fn tiny_table(rows: usize) -> Vec<f32> {
        let mut table = vec![0.0f32; rows * DIM];
        table[BTRFS * DIM] = 1.0;
        table[XFS * DIM + 1] = 1.0;
        for row in 0..rows {
            if row != UNK && row != BTRFS && row != XFS {
                table[row * DIM + 2] = 0.5;
            }
        }
        table
    }

    fn tiny_vectorizer(shifted: bool) -> Result<CodeVectorizer> {
        let rows = if shifted { 9 } else { 8 };
        let model = StaticModel::from_owned(
            tiny_tokenizer(shifted),
            tiny_table(rows),
            rows,
            DIM,
            true,
            None,
            None,
        )?;
        Ok(CodeVectorizer {
            model: Arc::new(model),
        })
    }

    fn cosine(a: &[f32], b: &[f32]) -> f32 {
        let (dot, na, nb) = a
            .iter()
            .zip(b.iter())
            .fold((0.0, 0.0, 0.0), |(d, x, y), (&p, &q)| {
                (d + p * q, x + p * p, y + q * q)
            });
        dot / (na.sqrt() * nb.sqrt())
    }

    #[test]
    fn shared_token_ranks_above_unshared() {
        let v = tiny_vectorizer(false).expect("toy model must load");
        let query = v.vectorize_code("btrfs extent tree").unwrap();
        let same = v.vectorize_code("btrfs balance").unwrap();
        let other = v.vectorize_code("xfs repair").unwrap();

        assert!(
            (cosine(&query, &query) - 1.0).abs() < 1e-5,
            "self-similarity must be 1.0"
        );
        // Each distinctive word must read its own row: any id/row
        // scramble (shifted, rotated, off-by-one) puts the energy
        // in the wrong coordinate.
        let btrfs = v.vectorize_code("btrfs").unwrap();
        let xfs = v.vectorize_code("xfs").unwrap();
        assert!(btrfs[0] > 0.9, "btrfs must read row 1, got {btrfs:?}");
        assert!(xfs[1] > 0.9, "xfs must read row 2, got {xfs:?}");
        assert!(
            cosine(&query, &same) > cosine(&query, &other) + 0.3,
            "shared distinctive token must outrank filler overlap: {} vs {}",
            cosine(&query, &same),
            cosine(&query, &other)
        );
    }

    #[test]
    fn shifted_ids_refuse_to_load() {
        // The PR #178 shape: the tokenizer grew by one inserted token
        // while the table did not.  model2vec-rs 0.5 rejects the mismatch
        // instead of silently embedding every token with its neighbour.
        let err = StaticModel::from_owned(
            tiny_tokenizer(true),
            tiny_table(8),
            8,
            DIM,
            true,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("but the tokenizer has"),
            "unexpected error: {err}"
        );
    }
}
