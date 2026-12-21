pub trait Crc {
    fn get(&mut self, data: &[u8]) -> u32;
}

pub trait AesEncrypt {
    fn run(&mut self, block: [u8; 16]) -> [u8; 16];

    fn run_cbc(&mut self, data: &mut [[u8; 16]]) {
        let mut cbc = [0; 16];
        for block in data {
            for i in 0..16 {
                cbc[i] ^= block[i];
            }
            cbc = self.run(cbc);
            *block = cbc;
        }
    }
}

pub trait AesDecrypt {
    fn run(&mut self, block: [u8; 16]) -> [u8; 16];

    fn run_cbc(&mut self, data: &mut [[u8; 16]]) {
        let mut cbc = [0; 16];
        for block in data {
            let mut dec = self.run(*block);
            for i in 0..16 {
                dec[i] ^= cbc[i];
            }
            (cbc, *block) = (*block, dec);
        }
    }
}

pub trait Aes: Sync + Send {
    fn encrypt(&self) -> impl AesEncrypt;
    fn decrypt(&self) -> impl AesDecrypt;
}
