module tb_aes32;

  logic [31:0] rs1;
  logic [31:0] rs2;
  logic [1:0]  bs;
  logic [1:0]  aes_op;
  logic [31:0] result;

  ibex_aes32 dut (
    .rs1_i(rs1),
    .rs2_i(rs2),
    .bs_i(bs),
    .aes_op_i(aes_op),
    .result_o(result)
  );

  initial begin
    rs1    = 32'h00000000;
    rs2    = 32'h00000000;
    aes_op = 2'b00;

    // bs = 0: S-box(00) = 63, rotate left by 0
    bs = 2'b00;
    #10;
    if (result !== 32'h00000063)
      $fatal(1, "bs=0 FAILED: expected 00000063, got %08h", result);
    $display("aes32esi bs=0 PASSED");

    // bs = 1: S-box(00) = 63, rotate left by 8
    bs = 2'b01;
    #10;
    if (result !== 32'h00006300)
      $fatal(1, "bs=1 FAILED: expected 00006300, got %08h", result);
    $display("aes32esi bs=1 PASSED");

    // bs = 2: S-box(00) = 63, rotate left by 16
    bs = 2'b10;
    #10;
    if (result !== 32'h00630000)
      $fatal(1, "bs=2 FAILED: expected 00630000, got %08h", result);
    $display("aes32esi bs=2 PASSED");

    // bs = 3: S-box(00) = 63, rotate left by 24
    bs = 2'b11;
    #10;
    if (result !== 32'h63000000)
      $fatal(1, "bs=3 FAILED: expected 63000000, got %08h", result);
    $display("aes32esi bs=3 PASSED");

    // Check XOR accumulation with rs1
    rs1 = 32'h12345678;
    bs  = 2'b00;
    #10;
    if (result !== 32'h1234561B)
      $fatal(1, "XOR test FAILED: expected 1234561B, got %08h", result);
    $display("aes32esi XOR test PASSED");

    // Test forward MixColumns byte contribution
    if (dut.aes_mixcolumn_byte_fwd(8'h63) !== 32'hA56363C6)
      $fatal(1, "Forward MixColumns FAILED: expected A56363C6, got %08h",
             dut.aes_mixcolumn_byte_fwd(8'h63));
    $display("Forward MixColumns test PASSED");

    if (dut.aes_mixcolumn_byte_fwd(8'h00) !== 32'h00000000)
      $fatal(1, "MixColumns 00 FAILED: got %08h",
             dut.aes_mixcolumn_byte_fwd(8'h00));

    if (dut.aes_mixcolumn_byte_fwd(8'h01) !== 32'h03010102)
      $fatal(1, "MixColumns 01 FAILED: got %08h",
             dut.aes_mixcolumn_byte_fwd(8'h01));

    if (dut.aes_mixcolumn_byte_fwd(8'h80) !== 32'h9B80801B)
      $fatal(1, "MixColumns 80 FAILED: got %08h",
             dut.aes_mixcolumn_byte_fwd(8'h80));

    $display("Additional MixColumns tests PASSED");

    // Test inverse MixColumns byte contribution
    if (dut.aes_mixcolumn_byte_inv(8'h63) !== 32'h90C15664)
      $fatal(1, "Inverse MixColumns FAILED: expected 90C15664, got %08h",
             dut.aes_mixcolumn_byte_inv(8'h63));

    $display("Inverse MixColumns test PASSED");

    // Test inverse AES S-box
    if (dut.aes_sbox_inv(8'h63) !== 8'h00)
      $fatal(1, "Inverse S-box 63 FAILED: expected 00, got %02h",
             dut.aes_sbox_inv(8'h63));

    if (dut.aes_sbox_inv(8'hED) !== 8'h53)
      $fatal(1, "Inverse S-box ED FAILED: expected 53, got %02h",
             dut.aes_sbox_inv(8'hED));

    if (dut.aes_sbox_inv(8'h7C) !== 8'h01)
      $fatal(1, "Inverse S-box 7C FAILED: expected 01, got %02h",
             dut.aes_sbox_inv(8'h7C));

    $display("Inverse AES S-box tests PASSED");

    // AES32ESMI: forward S-box + MixColumns, bs=0
    rs1 = 32'h00000000;
    rs2 = 32'h00000000;
    bs = 2'b00;
    aes_op = 2'b01;
    #10;
    if (result !== 32'hA56363C6)
      $fatal(1, "aes32esmi bs=0 FAILED: expected A56363C6, got %08h", result);
    $display("aes32esmi bs=0 PASSED");

    // AES32ESMI: forward S-box + MixColumns, bs=1
    bs = 2'b01;
    #10;
    if (result !== 32'h6363C6A5)
      $fatal(1, "aes32esmi bs=1 FAILED: expected 6363C6A5, got %08h", result);
    $display("aes32esmi bs=1 PASSED");

        // AES32ESMI: bs=2
    bs = 2'b10;
    #10;
    if (result !== 32'h63C6A563)
      $fatal(1, "aes32esmi bs=2 FAILED: expected 63C6A563, got %08h", result);
    $display("aes32esmi bs=2 PASSED");

    // AES32ESMI: bs=3
    bs = 2'b11;
    #10;
    if (result !== 32'hC6A56363)
      $fatal(1, "aes32esmi bs=3 FAILED: expected C6A56363, got %08h", result);
    $display("aes32esmi bs=3 PASSED");

    // AES32ESMI: XOR accumulation
    rs1 = 32'h12345678;
    bs = 2'b00;
    #10;
    if (result !== 32'hB75735BE)
      $fatal(1, "aes32esmi XOR FAILED: expected B75735BE, got %08h", result);
    $display("aes32esmi XOR test PASSED");

        // AES32DSI: inverse S-box only, input byte 00
    rs1 = 32'h00000000;
    rs2 = 32'h00000000;
    aes_op = 2'b10;

    bs = 2'b00;
    #10;
    if (result !== 32'h00000052)
      $fatal(1, "aes32dsi bs=0 FAILED: expected 00000052, got %08h", result);
    $display("aes32dsi bs=0 PASSED");

    bs = 2'b01;
    #10;
    if (result !== 32'h00005200)
      $fatal(1, "aes32dsi bs=1 FAILED: expected 00005200, got %08h", result);
    $display("aes32dsi bs=1 PASSED");

    bs = 2'b10;
    #10;
    if (result !== 32'h00520000)
      $fatal(1, "aes32dsi bs=2 FAILED: expected 00520000, got %08h", result);
    $display("aes32dsi bs=2 PASSED");

    bs = 2'b11;
    #10;
    if (result !== 32'h52000000)
      $fatal(1, "aes32dsi bs=3 FAILED: expected 52000000, got %08h", result);
    $display("aes32dsi bs=3 PASSED");

    // AES32DSI: XOR accumulation
    rs1 = 32'h12345678;
    bs = 2'b00;
    #10;
    if (result !== 32'h1234562A)
      $fatal(1, "aes32dsi XOR FAILED: expected 1234562A, got %08h", result);
    $display("aes32dsi XOR test PASSED");

    // AES32DSMI: inverse S-box + inverse MixColumns
    rs1 = 32'h00000000;
    aes_op = 2'b11;

    bs = 2'b00;
    #10;
    if (result !== 32'h50A7F451)
      $fatal(1, "aes32dsmi bs=0 FAILED: expected 50A7F451, got %08h", result);
    $display("aes32dsmi bs=0 PASSED");

    bs = 2'b01;
    #10;
    if (result !== 32'hA7F45150)
      $fatal(1, "aes32dsmi bs=1 FAILED: expected A7F45150, got %08h", result);
    $display("aes32dsmi bs=1 PASSED");

    bs = 2'b10;
    #10;
    if (result !== 32'hF45150A7)
      $fatal(1, "aes32dsmi bs=2 FAILED: expected F45150A7, got %08h", result);
    $display("aes32dsmi bs=2 PASSED");

    bs = 2'b11;
    #10;
    if (result !== 32'h5150A7F4)
      $fatal(1, "aes32dsmi bs=3 FAILED: expected 5150A7F4, got %08h", result);
    $display("aes32dsmi bs=3 PASSED");

    // AES32DSMI: XOR accumulation
    rs1 = 32'h12345678;
    bs = 2'b00;
    #10;
    if (result !== 32'h4293A229)
      $fatal(1, "aes32dsmi XOR FAILED: expected 4293A229, got %08h", result);
    $display("aes32dsmi XOR test PASSED");

    $display("All aes32esi tests passed.");
    $finish;
  end

endmodule